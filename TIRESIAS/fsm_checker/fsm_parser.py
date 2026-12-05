import re
from pathlib import Path

EDGE_RE = re.compile(r'\s*(S\d+)\s*->\s*(S\d+)\s*\[label="([^/]+?) / ([^"]+)"\];')

DOT_PATH = Path(__file__).parent / "fsm_merger" / "merged_fsm.dot"


def parse(dot_path=DOT_PATH):
    states = set()
    inputs = set()
    outputs = set()
    edges = []
    with open(dot_path) as f:
        for line in f:
            m = EDGE_RE.match(line)
            if not m:
                continue
            src, dst, inp, out = m.groups()
            inp = inp.strip()
            out = out.strip()
            states.add(src)
            states.add(dst)
            inputs.add(inp)
            outputs.add(out)
            edges.append((src, inp, out, dst))
    return {
        "states": sorted(states, key=lambda s: int(s[1:])),
        "inputs": sorted(inputs),
        "outputs": sorted(outputs),
        "edges": edges,
    }


if __name__ == "__main__":
    model = parse()
    print("states:", len(model["states"]))
    print("inputs:", len(model["inputs"]))
    print("outputs:", len(model["outputs"]))
    print("edges:", len(model["edges"]))
