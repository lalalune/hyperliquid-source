"""Place the recorded VacantEntry::insert_entry intervals in the split harnesses."""
import argparse
from collections import defaultdict
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-cleanup-splits-link/rebuild.py"))
R, M, D, G, Y, S, T, F, digest, read, require = (
    N[k] for k in ("R", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
SITES = (*R["SITES"], *N["SITES"])


def select(p, args, facts, eligible):
    records, raw = M["census"](args, facts)
    rows = defaultdict(list)
    for r in records:
        v = r["start"]
        if r["harness"] not in SITES or not eligible(r):
            continue
        reg = p.reg.get(v)
        if (reg is None or not reg["id"].startswith("node115-rsc-") or
                reg["source"]["body_sha256"] == reg["target_body_sha256"]):
            facts["excluded"].append(v)
            continue
        require(reg["id"] == f"node115-rsc-{v:x}" and r["end"] == p.frames[v] and
                r["dependency"] == reg["dependency"] and r["target_body_sha256"] == reg["target_body_sha256"],
                "matching sysroot interval")
        rows[r["harness"]].append(r)
    return rows, raw


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    table = D["locations"](p)
    rows, raw = select(p, args, facts, lambda r: r["generic"] ==
                       "<alloc::collections::btree::map::entry::VacantEntry<..>>::insert_entry")
    require(sum(map(len, rows.values())) == 48, "remaining vacant entries")
    compiled, predicted, controls = {}, {}, set()
    for h in sorted(rows):
        for v, group in R["load"](p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = N["search"](p, v, group, table, facts, controls)
    R["history"](p, args, facts, compiled, predicted)
    return G["finish"](p, compiled, predicted, facts, controls)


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
