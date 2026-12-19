#!/usr/bin/env python3
"""Compare inline-threshold variants of the deps-wave-requests probe with node #115.

    inline_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

BUILD_ROOT holds the target dirs of inline_build.sh. The FDE test is the one of
RE-002-i11391-codegen-units-sweep (its `sweep` is reused): a #115 FDE is matched when a
linked post-ThinLTO function of the same length is relocation-qualified equal to it; the
250 registered records of the harness packet are counted apart, with a corrupted-first-byte
control. Nothing is executed.
"""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VARIANTS = ("base", "it180", "it225", "it300")
OUT = HERE / "inline-pairs.json"
spec = importlib.util.spec_from_file_location(
    "cgu_compare", ROOT / "research/work-items/RE-002-i11391-codegen-units-sweep/cgu_compare.py")
SWEEP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SWEEP)
SWEEP.UNITS = VARIANTS


def result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = SWEEP.helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    census = (SWEEP.PACKET / "census.json").read_bytes()
    records = json.loads(census)["records"]
    hits, _, _, per = SWEEP.sweep(build_root, data, shift, frames, records)
    out = {"target_sha256": NODE, "packet_census_sha256": sha256(census).hexdigest(), "lto": "thin",
           "codegen_units": 16, "variants": {}}
    for v in VARIANTS:
        matched = {a for a, by in hits.items() if v in by}
        out["variants"][v] = {
            "rustflags_extra": "" if v == "base" else f"-C llvm-args=-inline-threshold={v[2:]}",
            "records_reproduced": per[v]["records_reproduced"],
            "records_reproduced_bytes": per[v]["records_reproduced_bytes"],
            "corrupted_first_byte_reproduced": per[v]["corrupted_first_byte_reproduced"],
            "linked_functions": per[v]["linked_functions"],
            "fdes_matched": len(matched),
            "fde_bytes_matched": sum(frames[a] - a for a in matched),
            "fdes_matched_by_base_only": sum(1 for by in hits.values() if "base" in by and v not in by),
            "fdes_matched_by_variant_only": sum(1 for by in hits.values() if v in by and "base" not in by),
            "fdes_matched_by_variant_only_list": [f"{a:#x}+{frames[a] - a}" for a, by in sorted(hits.items())
                                                  if v in by and "base" not in by],
        }
    return out


def main(argv):
    roots = [Path(a).resolve() for a in argv if not a.startswith("--")]
    require(roots, "usage: inline_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]")
    res = result(roots[0])
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in roots[1:]:
        require(json.dumps(result(r), indent=1, sort_keys=True) + "\n" == text, f"second build root differs: {r}")
    for v, d in res["variants"].items():
        print(f"{v:6s} records {d['records_reproduced']}/250  FDEs {d['fdes_matched']} ({d['fde_bytes_matched']} B)  "
              f"base-only {d['fdes_matched_by_base_only']}  variant-only {d['fdes_matched_by_variant_only']}")
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    elif OUT.exists():
        require(OUT.read_text() == text, "inline-pairs.json differs from this replay")
        print("inline-pairs.json OK")


if __name__ == "__main__":
    main(sys.argv[1:])
