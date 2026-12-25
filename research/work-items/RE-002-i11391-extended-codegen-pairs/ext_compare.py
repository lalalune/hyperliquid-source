#!/usr/bin/env python3
"""Compare extended LLVM optimizer and rustc -C codegen variants against node #115.

    ext_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

Uses linked post-ThinLTO objects from RE-002-node115-deps-wave-requests (reusing
RE-002-i11391-codegen-units-sweep/cgu_compare.py object/symbol loaders) and compares
against node #115 FDEs under each function's own 4-byte PC32/PLT32/GOTPCREL(X)
relocation masks, plus corrupted-first-byte control. Functions carrying non-small-model
relocations (such as 8-byte GOTOFF64/GOTPC64 from -C code-model=medium) are counted
and cannot match 4-byte-relocation #115 FDEs. Nothing is executed.
"""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SUPPORTED_RELOCS = (2, 4, 9, 41, 42)
MIN_UNMASKED = 36
VARIANTS = (
    "base",
    "cm-small",
    "iic5",
    "iic7",
    "sink-false",
    "fia",
    "rot4",
    "novec-loops",
    "novec-slp",
    "cm-medium",
    "mangle-v0",
)
FLAGS = {
    "base": "",
    "cm-small": "-C code-model=small",
    "iic5": "-C llvm-args=-inline-instr-cost=5",
    "iic7": "-C llvm-args=-inline-instr-cost=7",
    "sink-false": "-C llvm-args=-simplifycfg-sink-common=false",
    "fia": "-C llvm-args=-force-import-all",
    "rot4": "-C llvm-args=-rotation-max-header-size=4",
    "novec-loops": "-C no-vectorize-loops",
    "novec-slp": "-C no-vectorize-slp",
    "cm-medium": "-C code-model=medium",
    "mangle-v0": "-C symbol-mangling-version=v0",
}
OUT = HERE / "ext-pairs.json"
spec = importlib.util.spec_from_file_location(
    "cgu_compare", ROOT / "research/work-items/RE-002-i11391-codegen-units-sweep/cgu_compare.py"
)
SWEEP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SWEEP)
SWEEP.require = lambda ok, msg: require(bool(ok), msg)


def code_digests(funcs):
    full = sha256(
        b"".join(
            sorted(
                sha256(c.encode() + b"\0" + body + repr(rels).encode()).digest()
                for c, _, _, body, rels in funcs
            )
        )
    ).hexdigest()
    body_only = sha256(
        b"".join(
            sorted(
                sha256(body + repr(rels).encode()).digest()
                for _, _, _, body, rels in funcs
            )
        )
    ).hexdigest()
    return full, body_only


def result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = SWEEP.helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    census = (SWEEP.PACKET / "census.json").read_bytes()
    records = json.loads(census)["records"]
    by_frame_len = {}
    for a, b in frames.items():
        by_frame_len.setdefault(b - a, []).append(a)
    lengths = {r["end"] - r["start"] for r in records}

    hits = {}
    rec = {r["id"]: [] for r in records}
    per = {}
    digests = {}
    non_small_counts = {}

    for v in VARIANTS:
        funcs, nobj = SWEEP.linked_functions(build_root / v)
        digests[v] = code_digests(funcs)
        by_len = {}
        fde_hit = {}
        non_small = 0
        for crate, _, nm, body, rels in funcs:
            has_unsupported = any(k not in SUPPORTED_RELOCS for _, k, _ in rels)
            if has_unsupported:
                non_small += 1
                continue
            if len(body) in lengths:
                by_len.setdefault(len(body), set()).add((body, rels))
            if len(body) - 4 * len(rels) < MIN_UNMASKED:
                continue
            first = min((o for o, _, _ in rels), default=len(body))
            fields = None
            for a in by_frame_len.get(len(body), ()):
                target = data[a + shift : a + shift + len(body)]
                if body[:first] != target[:first]:
                    continue
                if fields is None:
                    fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                if compare(body, target, fields)["relocation_qualified"]:
                    fde_hit.setdefault(a, set()).add(crate)
        for a, cs in fde_hit.items():
            hits.setdefault(a, {})[v] = sorted(cs)
        reproduced, control = 0, 0
        for r in records:
            a, b = r["start"], r["end"]
            target = data[a + shift : b + shift]
            bad = bytes([target[0] ^ 1]) + target[1:]
            ok = bad_ok = False
            for body, rels in by_len.get(b - a, ()):
                fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                ok = ok or compare(body, target, fields)["relocation_qualified"]
                bad_ok = bad_ok or compare(body, bad, fields)["relocation_qualified"]
            if ok:
                reproduced += 1
                rec[r["id"]].append(v)
            control += int(bad_ok)
        require(control == 0, f"corrupted record targets reproduced at {v}")
        non_small_counts[v] = non_small
        per[v] = {
            "post_lto_objects": nobj,
            "linked_functions": len(funcs),
            "records_reproduced": reproduced,
            "records_reproduced_bytes": sum(r["end"] - r["start"] for r in records if v in rec[r["id"]]),
            "corrupted_first_byte_reproduced": control,
        }

    base_full, base_body = digests["base"]
    out = {
        "target_sha256": NODE,
        "packet_census_sha256": sha256(census).hexdigest(),
        "lto": "thin",
        "codegen_units": 16,
        "opt_level": 3,
        "variants": {},
    }
    for v in VARIANTS:
        matched = {a for a, by in hits.items() if v in by}
        full_d, body_d = digests[v]
        lost_ids = sorted(i for i, r in rec.items() if "base" in r and v not in r)
        gained_ids = sorted(i for i, r in rec.items() if v in r and "base" not in r)
        out["variants"][v] = {
            "rustflags_extra": FLAGS[v],
            "linked_code_sha256": full_d,
            "linked_code_equals_base": full_d == base_full,
            "body_multiset_sha256": body_d,
            "body_multiset_equals_base": body_d == base_body,
            "functions_with_non_small_relocs": non_small_counts[v],
            "records_reproduced": per[v]["records_reproduced"],
            "records_reproduced_bytes": per[v]["records_reproduced_bytes"],
            "records_lost_against_base": len(lost_ids),
            "records_gained_against_base": len(gained_ids),
            "records_lost_ids": lost_ids if len(lost_ids) <= 20 else None,
            "records_gained_ids": gained_ids,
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
    body_groups = {}
    for v in VARIANTS:
        body_groups.setdefault(out["variants"][v]["body_multiset_sha256"], []).append(v)
    out["identical_body_multiset_groups"] = sorted(g for g in body_groups.values() if len(g) > 1)
    return out


def main(argv):
    roots = [Path(a).resolve() for a in argv if not a.startswith("--")]
    require(bool(roots), "usage: ext_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]")
    res = result(roots[0])
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in roots[1:]:
        require(json.dumps(result(r), indent=1, sort_keys=True) + "\n" == text, f"second build root differs: {r}")
    print("identical code:", res["identical_code_groups"])
    print("identical body multiset:", res["identical_body_multiset_groups"])
    for v, d in res["variants"].items():
        print(
            f"{v:12s} records {d['records_reproduced']:3d}/250 (-{d['records_lost_against_base']} +{d['records_gained_against_base']})  "
            f"FDEs {d['fdes_matched']:6d} ({d['fde_bytes_matched']} B)  base-only {d['fdes_matched_by_base_only']:6d}  "
            f"var-only {d['fdes_matched_by_variant_only']:4d}  non_small={d['functions_with_non_small_relocs']:4d}  "
            f"same={d['linked_code_equals_base']} body_same={d['body_multiset_equals_base']}"
        )
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    elif OUT.exists():
        require(OUT.read_text() == text, "ext-pairs.json differs from this replay")
        print("ext-pairs.json OK")


if __name__ == "__main__":
    main(sys.argv[1:])
