"""Replay both remaining QP sort harnesses with complete compiler and peer checks."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


J = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sequences-link/rebuild.py"))
R = J["R"]
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-collect-link/rebuild.py"))
HARNESSES = {"rsc_c_qp1": 121, "rsc_c_qp2": 60}


def partials(p, args, facts, compiled, predicted, untouched):
    rows = p.rows
    raw = {v for v, r in rows.items() if p.reg[v]["source"]["body_sha256"] == r["source"]["body_sha256"]}
    require(len(raw) == untouched, "untouched compiler sections")
    for v in raw:
        src = p.reg[v]["source"]
        require(src["path"].endswith(M["RESIDUAL"] + "/bodies.bin") and
                facts["sources"][v]["original_offset"] == src["offset"], "untouched source location")
    p.rows = {v: r for v, r in rows.items() if v not in raw}
    R["history"](p, args, facts, compiled, predicted)
    p.rows = rows
    facts["untouched_sources"] = sorted(raw)


def cohort(args, limits, proposal, untouched=0, include=lambda r: True):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], duplicates={}, internal=[], harnesses=limits)
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    records, raw = M["census"](args, facts)
    rows, groups, plans = {}, {}, {}
    compiled, predicted, controls = {}, {}, set()
    for harness, expected in limits.items():
        selected = []
        for r in records:
            if r["harness"] != harness or not include(r):
                continue
            v, old = r["start"], p.reg.get(r["start"])
            if not old or old["id"] != f"node115-rsc-{v:x}" or old["target_body_sha256"] == old["source"]["body_sha256"]:
                facts["excluded"].append(v)
                continue
            require(r["target_body_sha256"] == old["target_body_sha256"] and
                    r["dependency"] == old["dependency"] and r["end"] == p.frames[v], "registered FDE")
            selected.append(r)
            rows[v] = r
        require(len(selected) == expected, "outstanding " + harness)
        for v, group in J["load"](p, args, facts, harness, selected, raw, compiled):
            groups[v] = group
            plans[v] = proposal(p, v, group, table, facts)
    require(len(groups) == sum(limits.values()), "disjoint compiler sections")
    for v, group in groups.items():
        common, choices, fields, labels, support = plans[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = dict(log, ordered=choices)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            dest = p.got.get(q) if k == 9 else q
            if dest in groups:
                facts["internal"].append(dict(caller=v, offset=j, target=dest, reference=name,
                                              callee=rows[dest]["symbol"]))
            link = F["field"](ref, labels[name], q, support[name])
            if name in choices:
                link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    partials(p, args, facts, compiled, predicted, untouched)
    return G["finish"](p, compiled, predicted, facts, controls)


def compare(args):
    return cohort(args, HARNESSES, lambda p, v, group, table, facts: W["domains"](p, group, table))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
