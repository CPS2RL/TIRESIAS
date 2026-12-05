from fsm_parser import parse


def build_header(model):
    states = model["states"]
    inputs = model["inputs"]
    outputs = model["outputs"] + ["UNOBSERVED"]
    edges = model["edges"]

    lines = []
    lines.append("MODULE main")
    lines.append("VAR")
    lines.append("  state : {%s};" % ", ".join(states))
    lines.append("  out : {%s};" % ", ".join(outputs))
    lines.append("IVAR")
    lines.append("  inp : {%s};" % ", ".join(inputs))
    lines.append("")
    lines.append("ASSIGN")
    lines.append("  init(state) := %s;" % states[0])
    lines.append("")

    lines.append("ASSIGN")
    lines.append("  next(state) := case")
    for src, inp, out, dst in edges:
        lines.append(f"    state = {src} & inp = {inp} : {dst};")
    lines.append("    TRUE : state;")
    lines.append("  esac;")
    lines.append("")

    lines.append("TRANS")
    trans_clauses = []
    for src, inp, out, dst in edges:
        trans_clauses.append(f"  ((state = {src} & inp = {inp}) -> out = {out})")
    lines.append(" &\n".join(trans_clauses) + " &")
    guard_disj = " | ".join(f"(state = {s} & inp = {i})" for s, i, _o, _d in edges)
    lines.append(f"  (!({guard_disj}) -> out = UNOBSERVED);")
    lines.append("")

    by_state = {}
    for src, inp, out, dst in edges:
        by_state.setdefault(src, set()).add(inp)

    lines.append("TRANS")
    clauses = []
    for s in states:
        legal = sorted(by_state.get(s, []))
        if not legal:
            continue
        disj = " | ".join(f"inp = {i}" for i in legal)
        clauses.append(f"  (state = {s} -> ({disj}))")
    lines.append(" &\n".join(clauses) + ";")
    lines.append("")

    return "\n".join(lines), outputs


if __name__ == "__main__":
    model = parse()
    header, outputs = build_header(model)
    print(header)
    print("-- output domain (incl. UNOBSERVED sentinel):", outputs)
