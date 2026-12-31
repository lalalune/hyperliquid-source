#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-009-i3923-abci-rmp-serde-wave9.

Reconstructs 21 previously uncompared first-party Node #115 abci (#3923)
<T as serde::Serialize>::serialize FDEs (+11,752 B, 0 non-reloc diffs)
using rustc +1.95.0 ThinLTO + rmp-serde 1.3.0 + rmp 0.8.15 + serde 1.0.228 +
tikv-jemallocator 0.6.0 (#![forbid(unsafe_code)], offline --locked).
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
HARNESS_DIR = PACKET_DIR / "abci_rmp_harness"
NODE_BIN = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

TARGETS = [
    (0x275ce30, 897, "<S897 as Serialize>::serialize (prune_bucket_guard/at2/active/hc, copy 1)", "S897"),
    (0x518c8d0, 897, "<S897 as Serialize>::serialize (prune_bucket_guard/at2/active/hc, copy 2)", "S897"),
    (0x2d21860, 781, "<Local781 as Serialize>::serialize (v/m/b, copy 1)", "Local781"),
    (0x5a03320, 781, "<S781 as Serialize>::serialize (v/m/b, copy 2)", "S781"),
    (0x276b8a0, 767, "<S767 as Serialize>::serialize (epoch_states/active_epoch/cur_epoch_state, copy 1)", "S767"),
    (0x51a77c0, 767, "<S767 as Serialize>::serialize (epoch_states/active_epoch/cur_epoch_state, copy 2)", "S767"),
    (0x2d293a0, 766, "<Local766 as Serialize>::serialize (running_heap/user_to_id_to_state/waiting, copy 1)", "Local766"),
    (0x5a0cae0, 766, "<S766 as Serialize>::serialize (running_heap/user_to_id_to_state/waiting, copy 2)", "S766"),
    (0x2d1f980, 524, "<Local524 as Serialize>::serialize (spot_to_range/ensure_order_bucket_guard)", "Local524"),
    (0x5aeb0f0, 519, "<S519 as Serialize>::serialize (initial_round/round_to_val stride 80)", "S519"),
    (0x4d74d40, 511, "<S511 as Serialize>::serialize (epoch_values/current/period/n_keep/current_round, stride 80)", "S511"),
    (0x4d748f0, 508, "<S508 as Serialize>::serialize (epoch_values/current/period/n_keep/current_round, stride 32)", "S508"),
    (0x5aeade0, 499, "<S499 as Serialize>::serialize (initial_round/round_to_val stride 32)", "S499"),
    (0x5363e30, 434, "<S434 as Serialize>::serialize (user_to_staking_link2 stride 41)", "S434"),
    (0x547d200, 431, "<S431 as Serialize>::serialize (ntt stride 152)", "S431"),
    (0x29a08e0, 353, "<S353 as Serialize>::serialize (OracleKindMap/OracleKind, copy 1)", "S353"),
    (0x517ec20, 353, "<S353 as Serialize>::serialize (OracleKindMap/OracleKind, copy 2)", "S353"),
    (0x2bbb8d0, 323, "<S323 as Serialize>::serialize (e/er skip_serializing_if, copy 1)", "S323"),
    (0x537f140, 323, "<S323 as Serialize>::serialize (e/er skip_serializing_if, copy 2)", "S323"),
    (0x276ee60, 276, "<S276 as Serialize>::serialize (mptc/ptc, copy 1)", "S276"),
    (0x5b065e0, 276, "<S276 as Serialize>::serialize (mptc/ptc, copy 2)", "S276"),
]

MANIFEST_FILES = [
    "README.md",
    "bodies.bin",
    "records.json",
    "abci_rmp_harness/Cargo.lock",
    "abci_rmp_harness/Cargo.toml",
    "abci_rmp_harness/base_l1map/Cargo.toml",
    "abci_rmp_harness/base_l1map/src/lib.rs",
    "abci_rmp_harness/src/lib.rs",
    "abci_rmp_harness/src/main.rs",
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
    for op in sorted(deps_dir.glob("abci_rmp_w9-*.o")):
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
            if nm.startswith(".text.") and "serialize" in nm and sh[5] > 0:
                funcs[nm] = (obj[sh[4] : sh[4] + sh[5]], relocs_by_sec.get(i, []))
    return funcs


def build_harness(target_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    target_dir = target_dir.resolve()
    for rel in ("src/lib.rs", "src/main.rs", "base_l1map/src/lib.rs"):
        rs_text = (HARNESS_DIR / rel).read_text(encoding="utf-8")
        require("#![forbid(unsafe_code)]" in rs_text, "Missing #![forbid(unsafe_code)] in %s" % rel)
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for pat in ("abci_rmp_w9*", "libabci_rmp_w9*"):
            for op in deps_dir.glob(pat):
                if op.is_file():
                    op.unlink(missing_ok=True)
    fp_dir = target_dir / "release" / ".fingerprint"
    if fp_dir.is_dir():
        for fp in fp_dir.glob("abci_rmp_w9-*"):
            shutil.rmtree(fp, ignore_errors=True)
    (target_dir / "release" / "abci_rmp_w9").unlink(missing_ok=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked"],
        cwd=HARNESS_DIR, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--bin", "abci_rmp_w9", "--", "-C", "save-temps"],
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
    body_offsets: dict[str, tuple[int, bytes, list[dict], str]] = {}
    records = []
    tot_b = tot_raw = tot_rels = tot_masked = 0
    for va, sz, label, struct_tag in TARGETS:
        end = va + sz
        require(fde_map.get(va) == end, "Exact FDE extent check failed at 0x%x" % va)
        tgt_raw = text_bytes[va - text_va : end - text_va]
        tgt_sha = sha256_bytes(tgt_raw)

        matches = []
        for nm, (code, rels) in sorted(funcs.items()):
            if struct_tag not in nm or len(code) != sz:
                continue
            raw_eq, masked_b, diffs = compare_body(code, tgt_raw, rels)
            if len(diffs) == 0:
                matches.append((nm, code, rels, raw_eq, masked_b))
        require(len(matches) == 1, "Expected 1 exact compiled template for 0x%x (%d B, %s), got %d" % (va, sz, label, len(matches)))
        nm, code, rels, raw_eq, masked_b = matches[0]
        c_sha = sha256_bytes(code)
        if c_sha not in body_offsets:
            off = len(bodies_buf)
            bodies_buf.extend(code)
            body_offsets[c_sha] = (off, code, rels, nm)
        off, _, _, _ = body_offsets[c_sha]

        records.append({
            "id": "node115-fp-i3923-abci-w9-%x" % va,
            "label": "abci %s (0x%x)" % (label, va),
            "component": "abci",
            "target": "node115",
            "start": va,
            "end": end,
            "size": sz,
            "compiled_section": nm,
            "target_body_sha256": tgt_sha,
            "source_offset": off,
            "source_body_sha256": c_sha,
            "source": {
                "path": "research/work-items/RE-009-i3923-abci-rmp-serde-wave9/bodies.bin",
                "encoding": "binary",
                "offset": off,
                "length": sz,
                "body_sha256": c_sha,
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO rmp-serde 1.3.0 clean-room rebuild (opt-level=3, overflow-checks=true, codegen-units=16, tikv-jemallocator=0.6.0, #![forbid(unsafe_code)])",
            "evidence": "research/work-items/RE-009-i3923-abci-rmp-serde-wave9/records.json",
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
        "work_item": "RE-009-i3923-abci-rmp-serde-wave9",
        "issue": "#3923",
        "component": "abci",
        "target": "node115",
        "target_binary_sha256": EXPECTED_NODE_SHA256,
        "compiler": "rustc 1.95.0",
        "profile": "release (opt-level=3, lto=thin, overflow-checks=true, codegen-units=16, rmp-serde=1.3.0, rmp=0.8.15, serde=1.0.228, tikv-jemallocator=0.6.0)",
        "forbid_unsafe_code": True,
        "window_count": len(records),
        "unique_templates": len(body_offsets),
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
    rec0 = summary["records"][0]  # 0x275ce30 (897 B, 16 relocs)
    src = rec0["source"]
    code = bodies[src["offset"] : src["offset"] + src["length"]]
    va, end = int(rec0["start"]), int(rec0["end"])
    tgt = text_bytes[va - text_va : end - text_va]
    rels = rec0["relocations"]
    masked = {b for r in rels for b in range(r["offset"], r["offset"] + r["width"])}
    res: dict[str, bool] = {}

    idx = next(i for i in range(len(code)) if i not in masked)
    mut = bytearray(code)
    mut[idx] ^= 1
    _, _, diffs = compare_body(bytes(mut), tgt, rels)
    require(len(diffs) == 1, "NC1 failed")
    res["nc1_body_1bit_flip"] = True

    r_shift = [dict(r) for r in rels]
    r_shift[0]["offset"] += 1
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

    rec_a = summary["records"][-1]  # 276 B
    rec_b = summary["records"][0]   # 897 B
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
            with tempfile.TemporaryDirectory(prefix="abci_w9_rebuild_") as td:
                rb, rs = build_artifacts(Path(td))
        else:
            rb, rs = build_artifacts(target_dir)
        require(rb == bodies and rs == summary, "Rebuilt artifacts differ from stored")

    ncs = run_negative_controls(bodies, summary, text_va, text_bytes)
    return {
        "window_count": summary["window_count"],
        "unique_templates": summary["unique_templates"],
        "total_bytes": summary["total_bytes"],
        "raw_equal_bytes": summary["raw_equal_bytes"],
        "total_relocations": summary["total_relocations"],
        "rebuild_verified": rebuild,
        "negative_controls": ncs,
    }


def write_manifest() -> None:
    lines = ["%s  %s" % (sha256_bytes((PACKET_DIR / f).read_bytes()), f) for f in MANIFEST_FILES]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--target-dir", type=Path, default=None)
    args = ap.parse_args()

    if args.write:
        td = args.target_dir or (REPO_ROOT / "work" / "abci_w8_target")
        bodies, summary = build_artifacts(td)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_manifest()
        print("WROTE %d windows (%d templates, %d B, %d raw-equal = %.2f%%, %d relocs, 0 diffs)" % (
            summary["window_count"], summary["unique_templates"], summary["total_bytes"],
            summary["raw_equal_bytes"], summary["raw_equal_pct"], summary["total_relocations"]
        ))
        return 0
    if args.self_test:
        res = verify_stored(rebuild=args.rebuild, target_dir=args.target_dir)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
