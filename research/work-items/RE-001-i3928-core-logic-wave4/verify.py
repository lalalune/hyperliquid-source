#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-001-i3928-core-logic-wave4.

Reconstructs 3 previously uncompared first-party Node #115 staking (#3928)
L1Set/L1Map drop_in_place FDEs (+911 B, 848/911 B = 93.08% raw-equal, 16 relocs,
0 non-reloc diffs) using rustc +1.95.0 ThinLTO + tikv-jemallocator = "=0.6.0"
(#![forbid(unsafe_code)], offline --locked).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "staking_drops_harness"
NODE_BIN = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

TARGETS = [
    (0x3cedcd0, 171, "drop_in_place<L1Set<TimeKey>>", "L1Set$LT$staking_drops_w4..TimeKey$GT$$GT$"),
    (0x3cf5c30, 362, "drop_in_place<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>", "drop_in_place$LT$staking_drops_w4..PairMaps$GT$"),
    (0x3d05970, 378, "drop_in_place<Option<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>>", "Option$LT$staking_drops_w4..PairMapsOpt$GT$$GT$"),
]

MANIFEST_FILES = [
    "README.md",
    "bodies.bin",
    "records.json",
    "staking_drops_harness/Cargo.lock",
    "staking_drops_harness/Cargo.toml",
    "staking_drops_harness/src/main.rs",
    "verify.py",
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf_text(path: Path) -> tuple[int, bytes, bytes]:
    raw = path.read_bytes()
    require(sha256_bytes(raw) == EXPECTED_NODE_SHA256, "Node #115 binary SHA-256 mismatch")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * 64) for i in range(e_shnum)]
    shstr = raw[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]
    for sh in shdrs:
        if shstr[sh[0] : shstr.index(0, sh[0])] == b".text":
            return sh[3], raw[sh[4] : sh[4] + sh[5]], raw
    raise RuntimeError(".text section not found")


def parse_obj_dir(deps_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for op in sorted(deps_dir.glob("staking_drops_w4-*.o")):
        obj = op.read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        e_shoff = struct.unpack_from("<Q", obj, 40)[0]
        _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * 64) for i in range(e_shnum)]
        shstr = obj[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]
        sec_names = [shstr[sh[0] : shstr.index(0, sh[0])].decode("utf-8", "replace") for sh in shdrs]
        relocs_by_sec: dict[int, list[dict]] = {}
        for sh in shdrs:
            if sh[1] == 4:
                entries = []
                for p in range(sh[4], sh[4] + sh[5], sh[9]):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                    entries.append({
                        "offset": int(r_off),
                        "width": 4,
                        "type": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_add),
                    })
                entries.sort(key=lambda r: r["offset"])
                relocs_by_sec[sh[7]] = entries
        for i, (nm, sh) in enumerate(zip(sec_names, shdrs)):
            if nm.startswith(".text.") and sh[5] > 0:
                funcs[nm] = (obj[sh[4] : sh[4] + sh[5]], relocs_by_sec.get(i, []))
    return funcs


def build_harness(target_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    target_dir = target_dir.resolve()
    rs_text = (HARNESS_DIR / "src" / "main.rs").read_text(encoding="utf-8")
    require("#![forbid(unsafe_code)]" in rs_text, "Missing #![forbid(unsafe_code)]")
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for op in deps_dir.glob("staking_drops_w4*"):
            if op.is_file():
                op.unlink(missing_ok=True)
    fp_dir = target_dir / "release" / ".fingerprint"
    if fp_dir.is_dir():
        for fp in fp_dir.glob("staking_drops_w4-*"):
            shutil.rmtree(fp, ignore_errors=True)
    (target_dir / "release" / "staking_drops_w4").unlink(missing_ok=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked"],
        cwd=HARNESS_DIR, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--", "-C", "save-temps"],
        cwd=HARNESS_DIR, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return parse_obj_dir(deps_dir)


def compare_body(compiled: bytes, target: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    require(len(compiled) == len(target), "Length mismatch: %d vs %d" % (len(compiled), len(target)))
    masked: set[int] = set()
    for r in relocs:
        off, w = int(r["offset"]), int(r.get("width", 4))
        require(0 <= off and off + w <= len(compiled), "Relocation out of bounds")
        for b in range(off, off + w):
            masked.add(b)
    diffs = [i for i in range(len(compiled)) if compiled[i] != target[i] and i not in masked]
    raw_eq = sum(1 for i in range(len(compiled)) if compiled[i] == target[i])
    return raw_eq, len(masked), diffs


def build_artifacts(target_dir: Path) -> tuple[bytes, dict]:
    funcs = build_harness(target_dir)
    text_va, text_bytes, raw_elf = load_elf_text(NODE_BIN)
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    import fde_extents
    _, fdes = fde_extents.eh_frame_records(raw_elf)
    fde_map = {r["start"]: r["end"] for r in fdes}

    bodies_buf = bytearray()
    records = []
    tot_b = tot_raw = tot_rels = tot_masked = 0
    for va, sz, label, needle in TARGETS:
        end = va + sz
        require(fde_map.get(va) == end, "Exact FDE extent check failed at 0x%x" % va)
        tgt_raw = text_bytes[va - text_va : end - text_va]
        tgt_sha = sha256_bytes(tgt_raw)
        cands = [(nm, val) for nm, val in funcs.items() if needle in nm and len(val[0]) == sz]
        require(len(cands) == 1, "Expected 1 compiled symbol for %s (%d B), got %d" % (needle, sz, len(cands)))
        code, rels = cands[0][1]
        raw_eq, masked_b, diffs = compare_body(code, tgt_raw, rels)
        require(len(diffs) == 0, "Non-reloc diffs at 0x%x (%s): %s" % (va, label, diffs))
        off = len(bodies_buf)
        bodies_buf.extend(code)
        c_sha = sha256_bytes(code)
        records.append({
            "id": "node115-fp-i3928-staking-w4-%x" % va,
            "label": "staking %s (0x%x)" % (label, va),
            "component": "staking",
            "target": "node115",
            "start": va,
            "end": end,
            "size": sz,
            "symbol_needle": needle,
            "target_body_sha256": tgt_sha,
            "source_offset": off,
            "source_body_sha256": c_sha,
            "source": {
                "path": "research/work-items/RE-001-i3928-core-logic-wave4/bodies.bin",
                "encoding": "binary",
                "offset": off,
                "length": sz,
                "body_sha256": c_sha,
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=true, codegen-units=16, #![forbid(unsafe_code)])",
            "evidence": "research/work-items/RE-001-i3928-core-logic-wave4/records.json",
            "relocations": rels,
            "relocation_count": len(rels),
            "masked_bytes": masked_b,
            "raw_equal_bytes": raw_eq,
            "non_reloc_diffs": 0,
            "relocation_qualified": True,
        })
        tot_b += sz
        tot_raw += raw_eq
        tot_rels += len(rels)
        tot_masked += masked_b

    summary = {
        "schema_version": 1,
        "work_item": "RE-001-i3928-core-logic-wave4",
        "issue": "#3928",
        "component": "staking",
        "target": "node115",
        "target_binary_sha256": EXPECTED_NODE_SHA256,
        "compiler": "rustc 1.95.0",
        "profile": "release (opt-level=3, lto=thin, overflow-checks=true, codegen-units=16, tikv-jemallocator=0.6.0)",
        "forbid_unsafe_code": True,
        "window_count": len(records),
        "total_bytes": tot_b,
        "raw_equal_bytes": tot_raw,
        "raw_equal_pct": round(100.0 * tot_raw / tot_b, 2),
        "total_relocations": tot_rels,
        "total_masked_bytes": tot_masked,
        "non_reloc_diffs": 0,
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": records,
    }
    return bytes(bodies_buf), summary


def check_manifest() -> None:
    lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(lines) == len(MANIFEST_FILES), "Expected %d manifest entries, got %d" % (len(MANIFEST_FILES), len(lines)))
    for ln in lines:
        digest, fname = ln.split(None, 1)
        p = PACKET_DIR / fname.strip()
        require(p.is_file(), "Missing manifest file: %s" % fname)
        require(sha256_bytes(p.read_bytes()) == digest, "Manifest digest mismatch: %s" % fname)


def run_negative_controls(bodies: bytes, summary: dict, text_va: int, text_bytes: bytes) -> dict[str, bool]:
    rec0 = summary["records"][1]  # 0x3cf5c30 (362 B, 7 relocs)
    src = rec0["source"]
    code = bodies[src["offset"] : src["offset"] + src["length"]]
    va, end = int(rec0["start"]), int(rec0["end"])
    tgt = text_bytes[va - text_va : end - text_va]
    rels = rec0["relocations"]
    masked = {b for r in rels for b in range(r["offset"], r["offset"] + r["width"])}
    res: dict[str, bool] = {}

    idx = next(i for i in range(len(code)) if i not in masked)
    mut = bytearray(code); mut[idx] ^= 1
    _, _, diffs = compare_body(bytes(mut), tgt, rels)
    require(len(diffs) == 1, "NC1 failed")
    res["nc1_body_1bit_flip"] = True

    r_shift = [dict(r) for r in rels]; r_shift[0]["offset"] += 1
    _, _, diffs = compare_body(code, tgt, r_shift)
    require(len(diffs) > 0, "NC2 failed")
    res["nc2_reloc_shift_plus1"] = True

    _, _, diffs = compare_body(code, tgt, rels[1:])
    require(len(diffs) > 0, "NC3 failed")
    res["nc3_reloc_drop"] = True

    nc4_ok = False
    try:
        compare_body(code[:-1], tgt, rels)
    except RuntimeError:
        nc4_ok = True
    require(nc4_ok, "NC4 failed")
    res["nc4_size_truncation"] = True

    wrong = text_bytes[va + 4 - text_va : end + 4 - text_va]
    _, _, diffs = compare_body(code, wrong, rels)
    require(len(diffs) > 0, "NC5 failed")
    res["nc5_wrong_target_va"] = True

    rec_a = summary["records"][0]
    rec_b = summary["records"][2]
    code_a = bodies[rec_a["source"]["offset"] : rec_a["source"]["offset"] + rec_a["source"]["length"]]
    tgt_b = text_bytes[rec_b["start"] - text_va : rec_b["start"] + len(code_a) - text_va]
    _, _, diffs = compare_body(code_a, tgt_b, rec_a["relocations"])
    require(len(diffs) > 0, "NC6 failed")
    res["nc6_cross_target_swap"] = True
    return res


def verify_stored(rebuild: bool, target_dir: Path | None = None) -> dict:
    check_manifest()
    bodies = BODIES_PATH.read_bytes()
    summary = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    require(sha256_bytes(bodies) == summary["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    text_va, text_bytes, _ = load_elf_text(NODE_BIN)
    for rec in summary["records"]:
        va, end = int(rec["start"]), int(rec["end"])
        tgt = text_bytes[va - text_va : end - text_va]
        require(sha256_bytes(tgt) == rec["target_body_sha256"], "Target digest mismatch at 0x%x" % va)
        src = rec["source"]
        code = bodies[src["offset"] : src["offset"] + src["length"]]
        require(sha256_bytes(code) == src["body_sha256"], "Source digest mismatch at 0x%x" % va)
        raw_eq, masked_b, diffs = compare_body(code, tgt, rec["relocations"])
        require(len(diffs) == 0, "Non-reloc diff at 0x%x" % va)
        require(raw_eq == rec["raw_equal_bytes"], "raw_equal mismatch at 0x%x" % va)
        require(masked_b == rec["masked_bytes"], "masked_bytes mismatch at 0x%x" % va)

    if rebuild:
        if target_dir is None:
            with tempfile.TemporaryDirectory(prefix="staking_w4_rebuild_") as td:
                rb, rs = build_artifacts(Path(td))
        else:
            rb, rs = build_artifacts(target_dir)
        require(rb == bodies and rs == summary, "Rebuilt artifacts differ from stored")

    ncs = run_negative_controls(bodies, summary, text_va, text_bytes)
    return {
        "window_count": summary["window_count"],
        "total_bytes": summary["total_bytes"],
        "raw_equal_bytes": summary["raw_equal_bytes"],
        "total_relocations": summary["total_relocations"],
        "rebuild_verified": rebuild,
        "negative_controls": ncs,
    }


def write_manifest() -> None:
    lines = ["%s  %s" % (sha256_bytes((PACKET_DIR / f).read_bytes()), f) for f in MANIFEST_FILES]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


EXPECTED_README_MD_EXACT = ['# RE-001-i3928-core-logic-wave4', '', 'Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, ThinLTO `codegen-units=16`, `tikv-jemallocator = "=0.6.0"`, offline `--locked`) reconstruction of **3 previously uncompared first-party Node #115 `staking` (#3928) `L1Set`/`L1Map` drop glue FDEs (`+911 B`, `848/911 B = 93.08%` raw-equal, `16` relocs, `0` non-reloc diffs)**:', '', '- **Target binary:** Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- **Reconstructed FDEs:**', '  1. `0x3cedcd0` (`171 B`, `163/171 B = 95.32%` raw-equal, 2 relocs): `drop_in_place<L1Set<TimeKey>>`', '  2. `0x3cf5c30` (`362 B`, `334/362 B = 92.27%` raw-equal, 7 relocs): `drop_in_place<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>`', '  3. `0x3d05970` (`378 B`, `351/378 B = 92.86%` raw-equal, 7 relocs): `drop_in_place<Option<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>>`', '', '## Verification', '', '```bash', 'python3 -B -O research/work-items/RE-001-i3928-core-logic-wave4/verify.py --self-test --rebuild', 'python3 -B -O -m unittest tests/test_staking_i3928_core_logic_wave4_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--target-dir", type=Path, default=None)
    args = ap.parse_args()

    if args.write:
        td = args.target_dir or (REPO_ROOT / "work" / "staking_w4_target")
        bodies, summary = build_artifacts(td)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        print("WROTE %d windows (%d B, %d raw-equal = %.2f%%, %d relocs, 0 diffs)" % (
            summary["window_count"], summary["total_bytes"], summary["raw_equal_bytes"],
            summary["raw_equal_pct"], summary["total_relocations"]
        ))
        return 0
    if args.self_test:
        res = verify_stored(rebuild=args.rebuild, target_dir=args.target_dir)
        print(json.dumps(res, indent=2))
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
