#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-004-i3908-assets-priv-qty-serde-errors.

Compiles assets_priv_qty_serde_errors.rs (#![forbid(unsafe_code)], zero external Cargo deps)
with rustc 1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=true
and verifies all 26 first-party Node #115 `assets` (`l1/src/qtys/*`) Priv-quantity serde
error formatter FDEs (11 × 69 B + 15 × 62 B = 1,689 B) at 0 non-relocation byte diffs,
including exact `.rodata` format-template checks, deterministic double-build, and 5 negative
corruption controls.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
NODE_BIN = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST_SRC = PACKET_DIR / "assets_priv_qty_serde_errors.rs"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
OWNERSHIP_PY = REPO_ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

RUSTC_FLAGS = [
    "--edition=2021",
    "--crate-type=lib",
    "--crate-name=assets_priv_qty_err",
    "-C", "opt-level=3",
    "-C", "overflow-checks=true",
    "-C", "codegen-units=1",
    "--emit=obj",
]

# (start_va, end_va, rust_symbol_substr, label, expected_template_str, tpl_disp_off)
TARGETS: list[tuple[int, int, str, str, str, int]] = [
    # 11 x 69 B (rmp_serde::decode::Error::custom)
    (0x25CDD50, 0x25CDD95, "err_rmp_wei_i64", "WeiPriv visiting i64 rmp error formatter (CGU1, 69 B)", "invalid value {} for WeiPriv when visiting i64", 29),
    (0x3BD0030, 0x3BD0075, "err_rmp_px_i64_inter", "PxPriv intermediate u64 visiting i64 rmp error formatter (69 B)", "invalid value {} for PxPriv converting to intermediate u64 when visiting i64", 29),
    (0x3BD0120, 0x3BD0165, "err_rmp_px_i64", "PxPriv visiting i64 rmp error formatter (69 B)", "invalid value {} for PxPriv when visiting i64", 29),
    (0x3BD08A0, 0x3BD08E5, "err_rmp_px_u64", "PxPriv visiting u64 rmp error formatter (69 B)", "invalid value {} for PxPriv when visiting u64", 29),
    (0x41FACB0, 0x41FACF5, "err_rmp_sz_i64", "SzPriv visiting i64 rmp error formatter (69 B)", "invalid value {} for SzPriv when visiting i64", 29),
    (0x41FB020, 0x41FB065, "err_rmp_ntl_i64", "NtlPriv visiting i64 rmp error formatter (69 B)", "invalid value {} for NtlPriv when visiting i64", 29),
    (0x41FBBC0, 0x41FBC05, "err_rmp_szi_u64", "SziPriv visiting u64 rmp error formatter (69 B)", "invalid value {} for SziPriv when visiting u64", 29),
    (0x41FBC10, 0x41FBC55, "err_rmp_wei_i64", "WeiPriv visiting i64 rmp error formatter (CGU2, 69 B)", "invalid value {} for WeiPriv when visiting i64", 29),
    (0x41FCFF0, 0x41FD035, "err_rmp_ntli_u64", "NtliPriv visiting u64 rmp error formatter (69 B)", "invalid value {} for NtliPriv when visiting u64", 29),
    (0x41FD640, 0x41FD685, "err_rmp_big_ntl_i64", "BigNtlPriv visiting i64 rmp error formatter (69 B)", "invalid value {} for BigNtlPriv when visiting i64", 29),
    (0x4D61A00, 0x4D61A45, "err_rmp_wei_i64", "WeiPriv visiting i64 rmp error formatter (CGU3, 69 B)", "invalid value {} for WeiPriv when visiting i64", 29),
    # 15 x 62 B (serde_json::Error::custom)
    (0x23BBC50, 0x23BBC8E, "err_json_ntli_u64", "NtliPriv visiting u64 json error formatter (CGU1, 62 B)", "invalid value {} for NtliPriv when visiting u64", 25),
    (0x23BD330, 0x23BD36E, "err_json_px_u64", "PxPriv visiting u64 json error formatter (CGU1, 62 B)", "invalid value {} for PxPriv when visiting u64", 25),
    (0x25CDD10, 0x25CDD4E, "err_json_szi_u64", "SziPriv visiting u64 json error formatter (CGU1, 62 B)", "invalid value {} for SziPriv when visiting u64", 25),
    (0x25CDDA0, 0x25CDDDE, "err_json_wei_i64", "WeiPriv visiting i64 json error formatter (CGU1, 62 B)", "invalid value {} for WeiPriv when visiting i64", 25),
    (0x25CEF60, 0x25CEF9E, "err_json_big_ntl_i64", "BigNtlPriv visiting i64 json error formatter (CGU1, 62 B)", "invalid value {} for BigNtlPriv when visiting i64", 25),
    (0x2B93C30, 0x2B93C6E, "err_json_sz_i64", "SzPriv visiting i64 json error formatter (CGU1, 62 B)", "invalid value {} for SzPriv when visiting i64", 25),
    (0x2D11460, 0x2D1149E, "err_json_ntl_i64", "NtlPriv visiting i64 json error formatter (CGU1, 62 B)", "invalid value {} for NtlPriv when visiting i64", 25),
    (0x3BD0860, 0x3BD089E, "err_json_px_u64", "PxPriv visiting u64 json error formatter (CGU2, 62 B)", "invalid value {} for PxPriv when visiting u64", 25),
    (0x41FAC70, 0x41FACAE, "err_json_sz_i64", "SzPriv visiting i64 json error formatter (CGU2, 62 B)", "invalid value {} for SzPriv when visiting i64", 25),
    (0x41FB070, 0x41FB0AE, "err_json_ntl_i64", "NtlPriv visiting i64 json error formatter (CGU2, 62 B)", "invalid value {} for NtlPriv when visiting i64", 25),
    (0x41FBB80, 0x41FBBBE, "err_json_szi_u64", "SziPriv visiting u64 json error formatter (CGU2, 62 B)", "invalid value {} for SziPriv when visiting u64", 25),
    (0x41FBC60, 0x41FBC9E, "err_json_wei_i64", "WeiPriv visiting i64 json error formatter (CGU2, 62 B)", "invalid value {} for WeiPriv when visiting i64", 25),
    (0x41FD040, 0x41FD07E, "err_json_ntli_u64", "NtliPriv visiting u64 json error formatter (CGU2, 62 B)", "invalid value {} for NtliPriv when visiting u64", 25),
    (0x41FD690, 0x41FD6CE, "err_json_big_ntl_i64", "BigNtlPriv visiting i64 json error formatter (CGU2, 62 B)", "invalid value {} for BigNtlPriv when visiting i64", 25),
    (0x4D612C0, 0x4D612FE, "err_json_ntl_i64", "NtlPriv visiting i64 json error formatter (CGU3, 62 B)", "invalid value {} for NtlPriv when visiting i64", 25),
    # 4 x 70 B (Err(serde_json::Error::custom) as Result<u64, Error>)
    (0x23BCBA0, 0x23BCBE6, "res_json_px_i64_inter", "PxPriv intermediate u64 visiting i64 json Err result (CGU1, 70 B)", "invalid value {} for PxPriv converting to intermediate u64 when visiting i64", 25),
    (0x23BCBF0, 0x23BCC36, "res_json_px_i64", "PxPriv visiting i64 json Err result (CGU1, 70 B)", "invalid value {} for PxPriv when visiting i64", 25),
    (0x3BD0080, 0x3BD00C6, "res_json_px_i64_inter", "PxPriv intermediate u64 visiting i64 json Err result (CGU2, 70 B)", "invalid value {} for PxPriv converting to intermediate u64 when visiting i64", 25),
    (0x3BD00D0, 0x3BD0116, "res_json_px_i64", "PxPriv visiting i64 json Err result (CGU2, 70 B)", "invalid value {} for PxPriv when visiting i64", 25),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_rustc_195() -> str:
    rustup = shutil.which("rustup")
    if rustup:
        out = subprocess.check_output([rustup, "which", "--toolchain", "1.95.0", "rustc"], text=True).strip()
        if out and Path(out).is_file():
            return out
    rustc = shutil.which("rustc")
    if rustc and "1.95.0" in subprocess.check_output([rustc, "--version"], text=True):
        return rustc
    raise RuntimeError("rustc 1.95.0 not found")


def _load_ownership():
    spec = importlib.util.spec_from_file_location("own_priv_err", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["own_priv_err"] = mod
    spec.loader.exec_module(mod)
    return mod


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * 64) for i in range(e_shnum)]
    st_off, st_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = obj[st_off : st_off + st_sz]

    relas: dict[str, list[dict]] = {}
    for sh in shdrs:
        nm = shstr[sh[0] : shstr.index(0, sh[0])].decode("utf-8", "replace")
        if nm.startswith(".rela.text."):
            tsec = nm[5:]
            rs = []
            for ro in range(sh[4], sh[4] + sh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, ro)
                rs.append({"offset": r_off, "width": 4, "type": r_info & 0xFFFFFFFF, "addend": r_add})
            relas[tsec] = sorted(rs, key=lambda x: x["offset"])

    out: dict[str, tuple[bytes, list[dict]]] = {}
    for sh in shdrs:
        nm = shstr[sh[0] : shstr.index(0, sh[0])].decode("utf-8", "replace")
        if nm.startswith(".text."):
            out[nm] = (obj[sh[4] : sh[4] + sh[5]], relas.get(nm, []))
    return out


def compile_once(rustc: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="priv_qty_err_") as td:
        obj = Path(td) / "out.o"
        subprocess.run([rustc, *RUSTC_FLAGS, "-o", str(obj), str(RUST_SRC)], check=True)
        return obj.read_bytes()


def decode_tpl(raw: bytes, img, va: int, disp_off: int) -> str:
    code = raw[img.offset(va) : img.offset(va) + 70]
    disp = struct.unpack_from("<i", code, disp_off)[0]
    tgt = va + disp_off + 4 + disp
    b = raw[img.offset(tgt) : img.offset(tgt) + 96]
    l1 = b[0]
    if len(b) < 3 + l1:
        raise ValueError('truncated format template')
    p1 = b[1 : 1 + l1].decode("ascii")
    if b[1 + l1] != 0xC0:
        raise ValueError(f"unexpected format template marker at {hex(tgt)}")
    l2 = b[2 + l1]
    if len(b) < 3 + l1 + l2:
        raise ValueError('truncated format template')
    p2 = b[3 + l1 : 3 + l1 + l2].decode("ascii")
    return f"{p1}{{}}{p2}"


def build_records() -> tuple[dict, bytes]:
    raw = NODE_BIN.read_bytes()
    if sha256_bytes(raw) != EXPECTED_NODE_SHA256:
        raise ValueError("Node #115 binary SHA-256 mismatch")

    own = _load_ownership()
    img = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))

    rustc = find_rustc_195()
    obj1 = compile_once(rustc)
    obj2 = compile_once(rustc)
    if obj1 != obj2:
        raise ValueError("non-deterministic rustc 1.95.0 object build")
    funcs = parse_obj_functions(obj1)

    bodies = bytearray()
    records = []
    total_raw_eq = 0
    total_relocs = 0
    total_masked = 0
    seen_shapes: set[str] = set()

    for start, end, sym_sub, label, want_tpl, tpl_disp_off in TARGETS:
        if start not in fde_map or fde_map[start] != end:
            raise ValueError(f"FDE extent mismatch at {hex(start)}: expected {hex(end)}, got {hex(fde_map.get(start, 0))}")
        got_tpl = decode_tpl(raw, img, start, tpl_disp_off)
        if got_tpl != want_tpl:
            raise ValueError(f"template mismatch at {hex(start)}: {got_tpl!r} != {want_tpl!r}")

        matches = [(k, v) for k, v in funcs.items() if f"{len(sym_sub)}{sym_sub}" in k]
        if len(matches) != 1:
            raise ValueError(f"expected unique symbol for {sym_sub}, got {[k for k, _ in matches]}")
        _, (body, rels) = matches[0]
        seen_shapes.add(sym_sub)

        tgt = raw[img.offset(start) : img.offset(start) + (end - start)]
        if len(body) != len(tgt):
            raise ValueError(f"length mismatch at {hex(start)}: compiled={len(body)} vs target={len(tgt)}")

        mask = set()
        for r in rels:
            for k in range(r["width"]):
                mask.add(r["offset"] + k)
        diffs = [i for i in range(len(tgt)) if i not in mask and body[i] != tgt[i]]
        if diffs:
            raise ValueError(f"non-relocation diffs at {hex(start)}: {diffs}")

        raw_eq = sum(1 for i in range(len(tgt)) if i not in mask)
        src_off = len(bodies)
        bodies.extend(body)
        total_raw_eq += raw_eq
        total_relocs += len(rels)
        total_masked += len(mask)

        records.append({
            "id": f"node115-fp-i3908-priv-qty-err-{start:x}",
            "label": label,
            "component": "assets",
            "target": "node115",
            "start": start,
            "end": end,
            "size": end - start,
            "symbol": sym_sub,
            "format_template": want_tpl,
            "target_body_sha256": sha256_bytes(tgt),
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "source": {
                "path": f"research/work-items/{PACKET_DIR.name}/bodies.bin",
                "encoding": "binary",
                "offset": src_off,
                "length": len(body),
                "body_sha256": sha256_bytes(body),
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": (
                "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                "-C overflow-checks=true clean-room rebuild (#![forbid(unsafe_code)], zero external deps)"
            ),
            "evidence": f"research/work-items/{PACKET_DIR.name}/records.json",
            "relocations": rels,
            "relocation_count": len(rels),
            "masked_bytes": len(mask),
            "raw_equal_bytes": raw_eq,
            "non_reloc_diffs": 0,
            "relocation_qualified": True,
        })

    total_bytes = sum(r["size"] for r in records)
    doc = {
        "schema_version": 1,
        "work_item": PACKET_DIR.name,
        "issue": "#3908",
        "component": "assets",
        "target": "node115",
        "target_binary_sha256": EXPECTED_NODE_SHA256,
        "compiler": "rustc 1.95.0",
        "rustc_flags": RUSTC_FLAGS,
        "forbid_unsafe_code": True,
        "double_build_deterministic": True,
        "unique_compiled_shapes": len(seen_shapes),
        "window_count": len(records),
        "total_bytes": total_bytes,
        "raw_equal_bytes": total_raw_eq,
        "raw_equal_pct": round(100.0 * total_raw_eq / total_bytes, 2),
        "total_relocations": total_relocs,
        "total_masked_bytes": total_masked,
        "non_reloc_diffs": 0,
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "records": records,
    }
    return doc, bytes(bodies)


def validate_committed(doc: dict, bodies: bytes, raw: bytes, img, fde_map: dict[int, int]) -> None:
    if doc.get("target_binary_sha256") != EXPECTED_NODE_SHA256:
        raise ValueError("target_binary_sha256 mismatch")
    if sha256_bytes(bodies) != doc.get("bodies_sha256"):
        raise ValueError("bodies.bin sha256 mismatch")
    if len(doc["records"]) != len(TARGETS):
        raise ValueError("record count mismatch")
    for r in doc["records"]:
        s, e = r["start"], r["end"]
        if fde_map.get(s) != e:
            raise ValueError(f"FDE extent mismatch at {hex(s)}")
        tgt = raw[img.offset(s) : img.offset(s) + (e - s)]
        if sha256_bytes(tgt) != r["target_body_sha256"]:
            raise ValueError(f"target body sha256 mismatch at {hex(s)}")
        src = bodies[r["source_offset"] : r["source_offset"] + r["size"]]
        if sha256_bytes(src) != r["source_body_sha256"]:
            raise ValueError(f"source body sha256 mismatch at {hex(s)}")
        mask = {rel["offset"] + k for rel in r["relocations"] for k in range(rel["width"])}
        diffs = [i for i in range(len(tgt)) if i not in mask and src[i] != tgt[i]]
        if diffs:
            raise ValueError(f"non-relocation diffs at {hex(s)}: {diffs}")


def run_negative_controls(doc: dict, bodies: bytes, raw: bytes, img, fde_map: dict[int, int]) -> list[str]:
    passed = []

    # 1. Flip non-relocation byte in bodies.bin
    bad_bodies = bytearray(bodies)
    bad_bodies[0] ^= 0xFF
    bad_doc = copy.deepcopy(doc)
    bad_doc["bodies_sha256"] = sha256_bytes(bytes(bad_bodies))
    bad_doc["records"][0]["source_body_sha256"] = sha256_bytes(bytes(bad_bodies[: bad_doc["records"][0]["size"]]))
    try:
        validate_committed(bad_doc, bytes(bad_bodies), raw, img, fde_map)
        raise AssertionError("control 1 accepted flipped opcode byte")
    except ValueError:
        passed.append("flipped_opcode_byte")

    # 2. Tamper FDE end extent
    bad_doc = copy.deepcopy(doc)
    bad_doc["records"][0]["end"] += 1
    try:
        validate_committed(bad_doc, bodies, raw, img, fde_map)
        raise AssertionError("control 2 accepted bad FDE end")
    except ValueError:
        passed.append("bad_fde_end")

    # 3. Tamper target_body_sha256
    bad_doc = copy.deepcopy(doc)
    bad_doc["records"][0]["target_body_sha256"] = "0" * 64
    try:
        validate_committed(bad_doc, bodies, raw, img, fde_map)
        raise AssertionError("control 3 accepted bad target sha256")
    except ValueError:
        passed.append("bad_target_sha256")

    # 4. Drop relocation entry (unmasked relocation byte diverges)
    bad_doc = copy.deepcopy(doc)
    bad_doc["records"][0]["relocations"] = bad_doc["records"][0]["relocations"][1:]
    try:
        validate_committed(bad_doc, bodies, raw, img, fde_map)
        raise AssertionError("control 4 accepted dropped relocation")
    except ValueError:
        passed.append("dropped_relocation")

    # 5. Tamper bodies_sha256
    bad_doc = copy.deepcopy(doc)
    bad_doc["bodies_sha256"] = "f" * 64
    try:
        validate_committed(bad_doc, bodies, raw, img, fde_map)
        raise AssertionError("control 5 accepted bad bodies sha256")
    except ValueError:
        passed.append("bad_bodies_sha256")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_doc, live_bodies = build_records()
    if args.write:
        BODIES_PATH.write_bytes(live_bodies)
        RECORDS_PATH.write_text(json.dumps(live_doc, indent=2) + "\n")

    committed_doc = json.loads(RECORDS_PATH.read_text())
    committed_bodies = BODIES_PATH.read_bytes()
    if committed_bodies != live_bodies:
        raise ValueError("rebuilt bodies.bin differs from committed bodies.bin")
    if committed_doc["bodies_sha256"] != live_doc["bodies_sha256"]:
        raise ValueError("rebuilt records.json bodies_sha256 differs from committed")

    raw = NODE_BIN.read_bytes()
    own = _load_ownership()
    img = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    validate_committed(committed_doc, committed_bodies, raw, img, fde_map)
    controls = run_negative_controls(committed_doc, committed_bodies, raw, img, fde_map)
    print(
        f"PASS: {committed_doc['window_count']} assets Priv-qty serde error FDEs "
        f"({committed_doc['total_bytes']:,} B, {committed_doc['raw_equal_bytes']:,} B raw-equal "
        f"= {committed_doc['raw_equal_pct']}%, 0 non-reloc diffs, "
        f"{committed_doc['unique_compiled_shapes']} compiled shapes, controls={len(controls)}/5 rejected)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
