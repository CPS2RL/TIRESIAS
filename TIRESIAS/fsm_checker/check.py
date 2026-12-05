import re
import subprocess
import tempfile
from pathlib import Path

from fsm_parser import parse
from smv_builder import build_header
from properties_ltl import PROPERTIES, SKIPPED

NUXMV = str(Path.home() / ".local" / "bin" / "nuXmv")


def build_base_model(model):
    header, _outputs = build_header(model)
    parts = [header]
    seen_aux = set()
    for p in PROPERTIES:
        for line in p.get("aux", []):
            if line not in seen_aux:
                parts.append(line)
                seen_aux.add(line)
    parts.append("")
    return "\n".join(parts)


def run_one(base_model_text, prop):
    smv_text = base_model_text + f"\nLTLSPEC {prop['ltl']};\n"

    tmpdir = Path(tempfile.mkdtemp())
    smv_path = tmpdir / "model.smv"
    cmd_path = tmpdir / "run.cmd"
    smv_path.write_text(smv_text)
    cmd_path.write_text(
        f"read_model -i {smv_path}\n"
        "flatten_hierarchy\n"
        "encode_variables\n"
        "build_model\n"
        "check_ltlspec\n"
        "show_traces -p 3\n"
        "quit\n"
    )
    r = subprocess.run([NUXMV, "-source", str(cmd_path)], stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=60)
    out = r.stdout + r.stderr

    m = re.search(r"-- specification\s+.*?\s+is\s+(true|false)", out, re.S)
    if not m:
        return None, out
    ok = m.group(1) == "true"
    trace = out if not ok else None
    return ok, trace


def extract_io_trace(trace_text):
    if not trace_text:
        return "(no trace captured)"

    lines = trace_text.splitlines()
    state_row = out_row = inp_row = None
    for line in lines:
        cells = line.split("\t")
        if cells and cells[0] == "state":
            state_row = cells[1:]
        elif cells and cells[0] == "out":
            out_row = cells[1:]
        elif cells and cells[0] == "inp":
            inp_row = cells[1:]

    if not (state_row and out_row and inp_row):
        return trace_text.strip()[:500]

    pairs = []
    pending_out = None
    for s, o, i in zip(state_row, out_row, inp_row):
        if o != "-":
            pending_out = o
        if i != "-" and pending_out is not None:
            pairs.append((i, pending_out))

    if not pairs:
        return trace_text.strip()[:500]
    return " ; ".join(f"inp={i} -> out={o}" for i, o in pairs)


def main():
    model = parse()
    base = build_base_model(model)

    violations = []
    holds = []
    errors = []

    for p in PROPERTIES:
        ok, trace = run_one(base, p)
        if ok is None:
            errors.append((p["id"], trace))
        elif ok:
            holds.append(p["id"])
        else:
            violations.append((p, trace))

    print("=" * 70)
    print(f"Total Violations: {len(violations)}")
    print("=" * 70)
    print()

    n = 0
    for p, trace in violations:
        n += 1
        evidence = extract_io_trace(trace)
        print(f"Issue {n}: {p['clause']} (p.{p['page']})")
        print(f"Evidence: {evidence}")
        print()

    if errors:
        print("-- properties nuXmv could not evaluate (raw output below):")
        for pid, raw in errors:
            print(f"  {pid}:")
            print(raw[-1500:])
            print()

    return violations, holds, errors


if __name__ == "__main__":
    main()
