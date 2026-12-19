#!/usr/bin/env python3
"""Compare one-setting variants of the deps-wave-requests probe with node #115.

    pair_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

BUILD_ROOT holds the Cargo target dirs base, debug-assertions and panic-abort built by
pair_build.sh (thin LTO, 16 codegen units, one profile setting changed). Two tests per
variant, both against the pinned #115 ELF only (nothing is executed):

1. FDE matching, as in RE-002-i11391-codegen-units-sweep (its `sweep` is reused): a
   #115 FDE is matched when a linked post-ThinLTO function of the same length is
   relocation-qualified equal to it; the 250 registered records of the harness packet
   are counted separately, with a corrupted-first-byte control.
2. Panic Location records (RE-002-i11391-location-copy-census `locations`) of the linked
   executable whose file is a Rust standard-library source (/rustc/<commit>/library/...,
   the same published sources as #115): which of them occur in #115's records.
   Records that only a variant emits are that variant's own panic sites.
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
VARIANTS = ("base", "debug-assertions", "panic-abort")
OUT = HERE / "pairs.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SWEEP = load("cgu_compare", ROOT / "research/work-items/RE-002-i11391-codegen-units-sweep/cgu_compare.py")
LOC = load("census", ROOT / "research/work-items/RE-002-i11391-location-copy-census/census.py")
SWEEP.UNITS = VARIANTS  # sweep() iterates this tuple as target-dir names


def std_locations(blob):
    return {(f, l, c) for _, f, l, c in LOC.locations(blob) if f.startswith("/rustc/")}


def short(loc):
    f, l, c = loc
    return f"{f.split('/library/')[-1]}:{l}:{c}"


def result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = SWEEP.helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    census = (SWEEP.PACKET / "census.json").read_bytes()
    records = json.loads(census)["records"]
    hits, _, _, per = SWEEP.sweep(build_root, data, shift, frames, records)
    node_std = std_locations(data)
    node_files = {f for f, _, _ in node_std}
    locs = {v: std_locations((build_root / v / "release/requests").read_bytes()) for v in VARIANTS}
    out = {"target_sha256": NODE, "packet_census_sha256": sha256(census).hexdigest(),
           "lto": "thin", "codegen_units": 16, "node115_std_locations": len(node_std),
           "node115_std_location_files": len(node_files), "variants": {}}
    for v in VARIANTS:
        matched = {a for a, by in hits.items() if v in by}
        only = sorted(locs[v] - locs["base"])
        out["variants"][v] = {
            "records_reproduced": per[v]["records_reproduced"],
            "records_reproduced_bytes": per[v]["records_reproduced_bytes"],
            "corrupted_first_byte_reproduced": per[v]["corrupted_first_byte_reproduced"],
            "linked_functions": per[v]["linked_functions"],
            "fdes_matched": len(matched),
            "fde_bytes_matched": sum(frames[a] - a for a in matched),
            "std_locations": len(locs[v]),
            "std_locations_in_node115": len(locs[v] & node_std),
            "std_locations_not_in_base": len(only),
            "std_locations_not_in_base_in_node115": sorted(short(x) for x in only if x in node_std),
            "std_locations_not_in_base_list": [short(x) for x in only],
            "std_locations_not_in_base_whose_file_node115_uses": sum(1 for x in only if x[0] in node_files),
            "base_std_locations_not_in_variant": len(locs["base"] - locs[v]),
            "fdes_matched_by_base_only": sum(1 for by in hits.values() if "base" in by and v not in by),
            "fdes_matched_by_variant_only": sum(1 for by in hits.values() if v in by and "base" not in by),
            "fdes_matched_by_variant_only_list": [f"{a:#x}+{frames[a] - a}" for a, by in sorted(hits.items())
                                                  if v in by and "base" not in by],
        }
    return out


def main(argv):
    roots = [Path(a).resolve() for a in argv if not a.startswith("--")]
    require(roots, "usage: pair_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]")
    res = result(roots[0])
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in roots[1:]:
        require(json.dumps(result(r), indent=1, sort_keys=True) + "\n" == text, f"second build root differs: {r}")
    for v, d in res["variants"].items():
        print(f"{v:17s} records {d['records_reproduced']}/250  FDEs {d['fdes_matched']} ({d['fde_bytes_matched']} B)"
              f"  std Locations {d['std_locations']} (in #115 {d['std_locations_in_node115']}; not in base "
              f"{d['std_locations_not_in_base']}, of those in #115 {len(d['std_locations_not_in_base_in_node115'])})")
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    elif OUT.exists():
        require(OUT.read_text() == text, "pairs.json differs from this replay")
        print("pairs.json OK")
    return res


if __name__ == "__main__":
    main(sys.argv[1:])
