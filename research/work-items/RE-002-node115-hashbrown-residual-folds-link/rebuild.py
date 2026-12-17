"""Place map and vector destructors alongside the residual sort and iterator folds."""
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
HARNESSES = {"rsc4_mapdrop_a": 32, "rsc_c_sort1": 31, "rsc4_enumfold_k": 31}


def compare(args):
    return Q["cohort"](args, HARNESSES, lambda p, v, group, table, facts: Q["W"]["domains"](p, group, table),
                       untouched=16)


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
