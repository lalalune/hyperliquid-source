#!/usr/bin/env python3
"""Compare one-knob LLVM-option variants of the deps-wave-requests probe with node #115.

    knob_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

BUILD_ROOT holds the target dirs of knob_build.sh. The FDE test is the one of
RE-002-i11391-codegen-units-sweep (its `sweep` is reused): a #115 FDE is matched when a
linked post-ThinLTO function of the same length is relocation-qualified equal to it; the
250 registered records of the harness packet are counted apart, with a corrupted-first-byte
control. For every variant the multiset of linked post-LTO function bodies is hashed, so a
variant that changes no code (the no-op controls iil100 and icold45) is shown byte-identical
to base. A second BUILD_ROOT must give the identical result. Nothing is executed.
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
VARIANTS = ("base", "iil100", "icold45", "it250", "it225", "it100", "it300", "iil70", "iil50", "iil200",
            "icc60", "icc90", "ihint480", "ihint205", "icold120", "bin-it180", "bin-it225", "bin-iil70",
            "x-inline-instr-cost=7", "x-simplifycfg-sink-common=false", "x-force-import-all",
            "x-rotation-max-header-size=4", "x-inline-call-penalty=25")
KNOB = {"it": "inline-threshold", "iil": "import-instr-limit", "icc": "inline-cold-callsite-threshold",
        "ihint": "inlinehint-threshold", "icold": "inlinecold-threshold"}
OUT = HERE / "knob-pairs.json"
spec = importlib.util.spec_from_file_location(
    "cgu_compare", ROOT / "research/work-items/RE-002-i11391-codegen-units-sweep/cgu_compare.py")
SWEEP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SWEEP)
SWEEP.UNITS = VARIANTS


def flag(v):
    if v == "base":
        return ""
    if v.startswith("x-"):
        return f"-C llvm-args=-{v[2:]}"
    name = v[4:] if v.startswith("bin-") else v
    for pre in sorted(KNOB, key=len, reverse=True):
        if name.startswith(pre) and name[len(pre):].isdigit():
            return f"-C llvm-args=-{KNOB[pre]}={name[len(pre):]}"
    raise ValueError(v)


def applied(v):
    return ("final binary crate only (cargo rustc --bin requests --)" if v.startswith("bin-")
            else "every crate (RUSTFLAGS)")


def code_digest(build):
    funcs, _ = SWEEP.linked_functions(build)
    return sha256(b"".join(sorted(sha256(c.encode() + b"\0" + body + repr(rels).encode()).digest()
                                  for c, _, _, body, rels in funcs))).hexdigest()


def result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = SWEEP.helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    census = (SWEEP.PACKET / "census.json").read_bytes()
    records = json.loads(census)["records"]
    hits, _, rec, per = SWEEP.sweep(build_root, data, shift, frames, records)
    digests = {v: code_digest(build_root / v) for v in VARIANTS}
    base_digest = digests["base"]
    out = {"target_sha256": NODE, "packet_census_sha256": sha256(census).hexdigest(), "lto": "thin",
           "codegen_units": 16, "opt_level": 3, "variants": {}}
    for v in VARIANTS:
        matched = {a for a, by in hits.items() if v in by}
        digest = digests[v]
        out["variants"][v] = {
            "rustflags_extra": flag(v),
            "applied_to": "" if v == "base" else applied(v),
            "linked_code_sha256": digest,
            "linked_code_equals_base": digest == base_digest,
            "records_reproduced": per[v]["records_reproduced"],
            "records_reproduced_bytes": per[v]["records_reproduced_bytes"],
            "records_lost_against_base": sum(1 for r in rec.values() if "base" in r and v not in r),
            "records_gained_against_base": sum(1 for r in rec.values() if v in r and "base" not in r),
            "records_lost_ids": sorted(i for i, r in rec.items() if "base" in r and v not in r)
                                if sum(1 for r in rec.values() if "base" in r and v not in r) <= 10 else None,
            "records_gained_ids": sorted(i for i, r in rec.items() if v in r and "base" not in r),
            "corrupted_first_byte_reproduced": per[v]["corrupted_first_byte_reproduced"],
            "linked_functions": per[v]["linked_functions"],
            "fdes_matched": len(matched),
            "fde_bytes_matched": sum(frames[a] - a for a in matched),
            "fdes_matched_by_base_only": sum(1 for by in hits.values() if "base" in by and v not in by),
            "fdes_matched_by_variant_only": sum(1 for by in hits.values() if v in by and "base" not in by),
        }
    groups = {}
    for v in VARIANTS:
        groups.setdefault(out["variants"][v]["linked_code_sha256"], []).append(v)
    out["identical_code_groups"] = sorted(g for g in groups.values() if len(g) > 1)
    out["fdes_matched_by_some_variant_not_base"] = sorted(
        f"{a:#x}+{frames[a] - a}" for a, by in hits.items() if "base" not in by)
    return out


def main(argv):
    roots = [Path(a).resolve() for a in argv if not a.startswith("--")]
    require(roots, "usage: knob_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]")
    res = result(roots[0])
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in roots[1:]:
        require(json.dumps(result(r), indent=1, sort_keys=True) + "\n" == text, f"second build root differs: {r}")
    print("identical code:", res["identical_code_groups"])
    for v, d in res["variants"].items():
        print(f"{v:10s} records {d['records_reproduced']:3d}/250 (-{d['records_lost_against_base']} +{d['records_gained_against_base']})  "
              f"FDEs {d['fdes_matched']:6d} ({d['fde_bytes_matched']} B)  base-only {d['fdes_matched_by_base_only']:6d}  "
              f"variant-only {d['fdes_matched_by_variant_only']:4d}  same-code {d['linked_code_equals_base']}")
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    elif OUT.exists():
        require(OUT.read_text() == text, "knob-pairs.json differs from this replay")
        print("knob-pairs.json OK")


if __name__ == "__main__":
    main(sys.argv[1:])
