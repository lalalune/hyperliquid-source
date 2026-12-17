"""Resolve the retained VecDeque clones and BTreeMap drop specializations."""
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
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sort-link/rebuild.py"))
HARNESSES = {"rsc5_nearfix_rq": 71, "rsc5_vecstr_a": 44, "rsc_b_h4": 37}


def compare(args):
    checked = Q["cohort"](args, HARNESSES, lambda p, v, group, table, facts: Q["W"]["domains"](p, group, table),
                       untouched=0)
    report = json.loads(checked["linked-comparison.json"])
    records = {int(r["id"].rsplit("-", 1)[1], 16): r for r in report["records"]}
    aliases = []
    for edge in report["internal"]:
        if edge["reference"] == edge["callee"]:
            continue
        v, j, q = edge["caller"], edge["offset"], edge["target"]
        field, = [f for f in records[v]["fields"] if f["offset"] == j]
        evidence = field["support"]
        require(edge["reference"].replace("eMapAhj4_", "eMapAhj8_") == edge["callee"] and
                field["destination"] == q and evidence["compiler"] == report["sources"][str(q)]["sha256"] and
                evidence["size"] == records[q]["length"], "same helper code with distinct generic symbols")
        aliases.append([v, j, q])
    require(len(aliases) == 3 and {v for v, _, _ in aliases} == {0x5835a40}, "three alias references")
    return checked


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
