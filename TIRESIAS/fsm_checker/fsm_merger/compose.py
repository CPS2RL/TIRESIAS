
import os
import re
from dataclasses import dataclass, field
from typing import List, Dict, Tuple


_STATE_RE = re.compile(r'^\s*(\w+)\s*\[shape=', re.M)
_EDGE_RE = re.compile(r'^\s*(\w+)\s*->\s*(\w+)\s*\[label="([^"]*)"\]', re.M)
_INIT_RE = re.compile(r'__start\d+\s*->\s*(\w+)')


@dataclass
class Mealy:
    initial: str
    states: List[str] = field(default_factory=list)
    inputs: List[str] = field(default_factory=list)
    outputs: List[str] = field(default_factory=list)
    delta: Dict[Tuple[str, str], Tuple[str, str]] = field(default_factory=dict)
    origin: Dict[str, Tuple[str, str]] = field(default_factory=dict)

    def step(self, state: str, sym: str):
        return self.delta[(state, sym)]

    def is_complete(self):
        missing = [(s, i) for s in self.states for i in self.inputs
                   if (s, i) not in self.delta]
        return (not missing), missing


def parse_dot(path: str) -> Mealy:
    with open(path) as fh:
        text = fh.read()

    init_m = _INIT_RE.search(text)
    if not init_m:
        raise ValueError(f"{path}: no __startN -> initial-state edge found")
    initial = init_m.group(1)

    states = [s for s in _STATE_RE.findall(text) if not s.startswith("__start")]

    delta, inputs, outputs = {}, [], []
    for src, dst, label in _EDGE_RE.findall(text):
        if src.startswith("__start"):
            continue
        if "/" not in label:
            raise ValueError(f"{path}: edge label without '/': {label!r}")
        sym, out = (p.strip() for p in label.split("/", 1))
        if (src, sym) in delta:
            raise ValueError(f"{path}: nondeterministic edge ({src}, {sym})")
        delta[(src, sym)] = (dst, out)
        if sym not in inputs:
            inputs.append(sym)
        if out not in outputs:
            outputs.append(out)

    for s in (src for src, _ in delta):
        if s not in states:
            states.append(s)

    return Mealy(initial=initial, states=states, inputs=inputs,
                 outputs=outputs, delta=delta)


def _state_num(name: str) -> int:
    return int(name[1:])


def write_dot(m: Mealy, path: str):
    lines = ["digraph g {", ""]
    for s in sorted(m.states, key=_state_num):
        lines.append(f'\t{s} [shape="circle" label="{s}"];')
    for (src, sym), (dst, out) in sorted(
            m.delta.items(), key=lambda kv: (_state_num(kv[0][0]), kv[0][1])):
        lines.append(f'\t{src} -> {dst} [label="{sym} / {out}"];')
    lines.append("")
    lines.append('__start0 [label="" shape="none" width="0" height="0"];')
    lines.append(f"__start0 -> {m.initial};")
    lines.append("")
    lines.append("}")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


PASE_EXIT_OUTPUTS = ("PASE_COMPLETE",)
PASE_TO_COMM = [("COMM_ARM_FAILSAFE", "COMM_FAILSAFE_ARMED")]

COMM_EXIT_OUTPUTS = ("COMM_NOC_INSTALLED",)
COMM_TO_CASE = [
    ("COMM_WRITE_ACL_SELF",              "COMM_ACL_WRITTEN"),
    ("CASE_START_SESSION",               "CASE_SESSION_STARTED"),
    ("CASE_SEND_SIGMA1",                 "CASE_SIGMA1_SENT"),
    ("CASE_SEND_SIGMA3",                 "CASE_ESTABLISHED"),
    ("CASE_SEND_COMMISSIONING_COMPLETE", "CASE_COMMISSIONING_COMPLETE"),
]

class _GlobalNamer:

    def __init__(self):
        self._next = 0
        self.origin: Dict[str, Tuple[str, str]] = {}

    def new(self, phase: str, local_name: str) -> str:
        name = f"S{self._next}"
        self._next += 1
        self.origin[name] = (phase, local_name)
        return name


def _check_alphabets_disjoint(pase: Mealy, comm: Mealy, case: Mealy):
    sets = {"PASE": set(pase.inputs), "COMMISSIONING": set(comm.inputs),
            "CASE": set(case.inputs)}
    names = list(sets)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            overlap = sets[a] & sets[b]
            if overlap:
                raise ValueError(
                    f"alphabets of {a} and {b} are not disjoint: {sorted(overlap)} -- "
                    f"merge is undefined (a shared input symbol would need two "
                    f"different delta functions on the same (state, input) pair)")


def _renamed(m: Mealy, phase: str, namer: _GlobalNamer):
    ren = {s: namer.new(phase, s) for s in m.states}
    delta = {(ren[s], i): (ren[d], o) for (s, i), (d, o) in m.delta.items()}
    return ren, delta


def _exit_state(m: Mealy, ren: dict, entry_outputs, phase: str) -> str:
    entry_outputs = set(entry_outputs)
    seen = {o for (_, _), (_, o) in m.delta.items()} & entry_outputs
    if not seen:
        raise ValueError(f"{phase}: none of {sorted(entry_outputs)} appear as an output -- "
                          f"cannot locate boundary state")
    exits = {d for (s, i), (d, o) in m.delta.items() if o in entry_outputs}
    if len(exits) != 1:
        raise ValueError(f"{phase}: expected exactly one state entered by "
                          f"{sorted(entry_outputs)}, got {sorted(exits)} -- "
                          f"boundary state is not unique, refusing to merge")
    return ren[next(iter(exits))]


def _split_on_entry(delta: dict, target: str, entry_outputs, new_name: str):
    entry_outputs = set(entry_outputs)
    for (s, i), (d, o) in list(delta.items()):
        if d == target and o in entry_outputs:
            delta[(s, i)] = (new_name, o)
    for (s, i), (d, o) in list(delta.items()):
        if s == target:
            delta[(new_name, i)] = (new_name if d == target else d, o)
    return delta


def _bridge(delta: dict, src: str, sym: str, dst: str, out: str):
    prev = delta.get((src, sym))
    if prev is not None and prev != (dst, out):
        raise ValueError(f"bridge edge ({src}, {sym}) -> ({dst}, {out}) would "
                          f"overwrite learned transition -> {prev}")
    delta[(src, sym)] = (dst, out)


def _prune_unreachable(delta: dict, initial: str) -> dict:
    reachable, stack = {initial}, [initial]
    while stack:
        s = stack.pop()
        for (src, _), (dst, _) in delta.items():
            if src == s and dst not in reachable:
                reachable.add(dst)
                stack.append(dst)
    return {(s, i): (d, o) for (s, i), (d, o) in delta.items() if s in reachable}


def compose(fsm_dir: str) -> Mealy:
    pase = parse_dot(os.path.join(fsm_dir, "pase_fsm.dot"))
    comm = parse_dot(os.path.join(fsm_dir, "commissioning_fsm.dot"))
    case = parse_dot(os.path.join(fsm_dir, "case_fsm.dot"))

    _check_alphabets_disjoint(pase, comm, case)

    namer = _GlobalNamer()
    p_ren, delta = _renamed(pase, "PASE", namer)
    c_ren, c_delta = _renamed(comm, "COMMISSIONING", namer)
    k_ren, k_delta = _renamed(case, "CASE", namer)
    delta.update(c_delta)
    delta.update(k_delta)

    p_exit = _exit_state(pase, p_ren, PASE_EXIT_OUTPUTS, "PASE")
    p_done = namer.new("JUNCTION", f"split:{p_exit}:PASE_COMPLETE")
    _split_on_entry(delta, p_exit, PASE_EXIT_OUTPUTS, p_done)

    c_exit = _exit_state(comm, c_ren, COMM_EXIT_OUTPUTS, "COMMISSIONING")
    c_noc = namer.new("JUNCTION", f"split:{c_exit}:COMM_NOC_INSTALLED")
    _split_on_entry(delta, c_exit, COMM_EXIT_OUTPUTS, c_noc)

    src = p_done
    for idx, (sym, out) in enumerate(PASE_TO_COMM):
        last = idx == len(PASE_TO_COMM) - 1
        dst = c_ren[comm.initial] if last else namer.new("JUNCTION", f"pi1_hop{idx}")
        _bridge(delta, src, sym, dst, out)
        src = dst

    src = c_noc
    for idx, (sym, out) in enumerate(COMM_TO_CASE):
        last = idx == len(COMM_TO_CASE) - 1
        dst = k_ren[case.initial] if last else namer.new("JUNCTION", f"pi2_hop{idx}")
        _bridge(delta, src, sym, dst, out)
        src = dst

    initial = p_ren[pase.initial]
    delta = _prune_unreachable(delta, initial)

    states, inputs, outputs = [], [], []
    for (s, i), (d, o) in delta.items():
        for x, coll in ((s, states), (d, states), (i, inputs), (o, outputs)):
            if x not in coll:
                coll.append(x)
    states = sorted(states, key=_state_num)

    origin = {n: o for n, o in namer.origin.items() if n in states}
    return Mealy(initial=initial, states=states, inputs=inputs,
                 outputs=outputs, delta=delta, origin=origin)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    fsm_checker_dir = os.path.dirname(here)
    matterdiff_hardware_dir = os.path.dirname(fsm_checker_dir)
    fsm_dir = os.path.join(matterdiff_hardware_dir, "fsm")
    out_path = os.path.join(here, "merged_fsm.dot")

    m = compose(fsm_dir)
    write_dot(m, out_path)

    print(f"merged: {len(m.states)} states, {len(m.inputs)} inputs, "
          f"{len(m.outputs)} outputs")
    print(f"initial state: {m.initial}")
    complete, missing = m.is_complete()
    print(f"input-complete: {complete} ({len(missing)} missing (state, input) pairs)")
    print(f"written: {out_path}")
    print()
    print("state origin table:")
    for name in sorted(m.origin, key=lambda n: int(n[1:])):
        phase, local = m.origin[name]
        print(f"  {name}  <-  {phase}:{local}")
