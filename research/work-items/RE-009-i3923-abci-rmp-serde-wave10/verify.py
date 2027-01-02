#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-009-i3923-abci-rmp-serde-wave10.

Reconstructs 8 previously uncompared first-party Node #115 abci (#3923)
rmp_serde serializer FDEs (+5,963 B, 0 non-reloc diffs across 5 templates)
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
    (0x2cea160, 1454, "Compound::serialize_field::<CStaking> (c_staking, 26 fields, copy 1)", "serialize_field"),
    (0x56751e0, 1454, "Compound::serialize_field::<CStaking> (c_staking, 26 fields, copy 2)", "serialize_field"),
    (0x282e8a0, 716, "Compound::serialize_field::<H716> (h: q/Option<H256>, copy 1)", "serialize_field"),
    (0x5b6a7a0, 716, "Compound::serialize_field::<H716> (h: q/Option<H256>, copy 2)", "serialize_field"),
    (0x2ce7870, 713, "Compound::serialize_field::<Delegations> (user_to_delegations/validator_to_state)", "serialize_field"),
    (0x2ce88f0, 352, "Compound::serialize_field::<Option<Address>> (pmi)", "serialize_field"),
    (0x27564f0, 279, "<S279 as Serialize>::serialize (n skip_if_zero / m, copy 1)", "S279"),
    (0x5184630, 279, "<S279 as Serialize>::serialize (n skip_if_zero / m, copy 2)", "S279"),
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
    for op in sorted(deps_dir.glob("abci_rmp_w10-*.o")):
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
        for pat in ("abci_rmp_w10*", "libabci_rmp_w10*"):
            for op in deps_dir.glob(pat):
                if op.is_file():
                    op.unlink(missing_ok=True)
    fp_dir = target_dir / "release" / ".fingerprint"
    if fp_dir.is_dir():
        for fp in fp_dir.glob("abci_rmp_w10-*"):
            shutil.rmtree(fp, ignore_errors=True)
    (target_dir / "release" / "abci_rmp_w10").unlink(missing_ok=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked"],
        cwd=HARNESS_DIR, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--bin", "abci_rmp_w10", "--", "-C", "save-temps"],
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
    for va, sz, label, sym_tag in TARGETS:
        end = va + sz
        require(fde_map.get(va) == end, "Exact FDE extent check failed at 0x%x" % va)
        tgt_raw = text_bytes[va - text_va : end - text_va]
        tgt_sha = sha256_bytes(tgt_raw)

        matches = []
        for nm, (code, rels) in sorted(funcs.items()):
            if sym_tag not in nm or len(code) != sz:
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
            "id": "node115-fp-i3923-abci-w10-%x" % va,
            "label": "abci %s (0x%x)" % (label, va),
            "component": "abci",
            "target": "node115",
            "start": va,
            "end": end,
            "size": sz,
            "target_body_sha256": tgt_sha,
            "source_offset": off,
            "source_body_sha256": c_sha,
            "source": {
                "path": "research/work-items/RE-009-i3923-abci-rmp-serde-wave10/bodies.bin",
                "encoding": "binary",
                "offset": off,
                "length": sz,
                "body_sha256": c_sha,
            },
            "source_kind": "clean-room rust reconstruction",
            "boundary_basis": "eh_frame FDE",
            "evidence": "research/work-items/RE-009-i3923-abci-rmp-serde-wave10/README.md",
            "relocations": rels,
            "reloc_count": len(rels),
            "raw_equal_bytes": raw_eq,
            "masked_bytes": masked_b,
            "non_reloc_diffs": 0,
            "compiled_section": nm,
        })
        tot_b += sz
        tot_raw += raw_eq
        tot_rels += len(rels)
        tot_masked += masked_b

    bodies = bytes(bodies_buf)
    summary = {
        "schema_version": 1,
        "packet": "RE-009-i3923-abci-rmp-serde-wave10",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_NODE_SHA256,
        "toolchain": "rustc 1.95.0 (opt-level=3, overflow-checks=true, lto=thin, codegen-units=16)",
        "window_count": len(records),
        "unique_templates": len(body_offsets),
        "total_bytes": tot_b,
        "raw_equal_bytes": tot_raw,
        "raw_equal_pct": round(100.0 * tot_raw / tot_b, 2),
        "masked_bytes": tot_masked,
        "total_relocations": tot_rels,
        "non_reloc_diffs": 0,
        "bodies_sha256": sha256_bytes(bodies),
        "records": records,
    }
    return bodies, summary


def run_negative_controls(bodies: bytes, summary: dict, text_va: int, text_bytes: bytes) -> dict[str, bool]:
    recs = summary["records"]
    r0 = recs[0]
    va0, end0 = int(r0["start"]), int(r0["end"])
    s0 = r0["source"]
    c0 = bodies[s0["offset"] : s0["offset"] + s0["length"]]
    t0 = text_bytes[va0 - text_va : end0 - text_va]
    rels0 = r0["relocations"]

    nc1 = len(compare_body(bytes([c0[0] ^ 1]) + c0[1:], t0, rels0)[2]) > 0
    shifted = [{**r, "offset": r["offset"] + 1} for r in rels0 if r["offset"] + 1 + r.get("width", 4) <= len(c0)]
    nc2 = len(compare_body(c0, t0, shifted)[2]) > 0
    nc3 = len(compare_body(c0, t0, rels0[1:])[2]) > 0
    try:
        compare_body(c0[:-1], t0, rels0)
        nc4 = False
    except RuntimeError:
        nc4 = True
    t_wrong = text_bytes[va0 + 16 - text_va : end0 + 16 - text_va]
    nc5 = len(compare_body(c0, t_wrong, rels0)[2]) > 0
    r_other = next(r for r in recs if r["size"] != r0["size"])
    try:
        compare_body(c0, text_bytes[int(r_other["start"]) - text_va : int(r_other["end"]) - text_va], rels0)
        nc6 = False
    except RuntimeError:
        nc6 = True

    res = {
        "nc1_body_1bit_flip": nc1,
        "nc2_reloc_shift_plus1": nc2,
        "nc3_reloc_drop": nc3,
        "nc4_size_truncation": nc4,
        "nc5_wrong_target_va": nc5,
        "nc6_cross_target_swap": nc6,
    }
    require(all(res.values()), "Negative control failed: %s" % res)
    return res


def verify_stored(rebuild: bool = False, target_dir: Path | None = None) -> dict:
    require(MANIFEST_PATH.is_file(), "Missing MANIFEST.sha256")
    manifest_lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(manifest_lines) == len(MANIFEST_FILES), "Manifest line count mismatch")
    for ln in manifest_lines:
        digest, fname = ln.split(None, 1)
        p = PACKET_DIR / fname.strip()
        require(p.is_file(), "Missing manifest file: %s" % fname)
        require(sha256_bytes(p.read_bytes()) == digest, "Manifest digest mismatch: %s" % fname)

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
            with tempfile.TemporaryDirectory(prefix="abci_w10_rebuild_") as td:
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
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--target-dir", type=Path, default=None)
    args = ap.parse_args()

    if args.write:
        td = args.target_dir or (REPO_ROOT / "work" / "abci_w8_target")
        bodies, summary = build_artifacts(td)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        print("WROTE %d windows (%d templates, %d B, %d raw-equal = %.2f%%, %d relocs, 0 diffs)" % (
            summary["window_count"], summary["unique_templates"], summary["total_bytes"],
            summary["raw_equal_bytes"], summary["raw_equal_pct"], summary["total_relocations"]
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
