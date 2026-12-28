#!/usr/bin/env python3
"""Offline verifier and generator for RE-006-i3915-orderbook-frontend-order-rmp-25ddab0."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HARNESS = HERE / "harness"
HL_NODE = REPO / "artifacts" / "node" / "115" / "hl-node"
BODIES_BIN = HERE / "bodies.bin"
RECORDS_JSON = HERE / "records.json"

TARGET_START = 0x25DDAB0
TARGET_END = 0x25DDF26
TARGET_LEN = TARGET_END - TARGET_START  # 1142
TARGET_NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXPECTED_LITERALS = {
    0x083: ("coin", 0x459EC0),
    0x0C2: ("side", 0x45A034),
    0x0EA: ("A", 0x5F3ED7),
    0x0F3: ("B", 0x5F3ED3),
    0x118: ("limitPx", 0x5F1602),
    0x198: ("sz", 0x5F15D8),
    0x1D9: ("oid", 0x5F14B4),
    0x23B: ("triggerCondition", 0x456B20),
    0x267: ("isTrigger", 0x5F1847),
    0x294: ("triggerPx", 0x5F1850),
    0x2DC: ("isPositionTpsl", 0x5F1859),
    0x308: ("reduceOnly", 0x5F15DA),
    0x334: ("orderType", 0x5F1867),
    0x361: ("origSz", 0x5F1870),
    0x38C: ("tif", 0x5F14A3),
    0x3B7: ("cloid", 0x5F15FD),
}

EXPECTED_CALLS = {
    0x02A: ("rmp::encode::write_map_len", 0x25E7670, False),
    0x06A: ("rmp::encode::write_array_len", 0x25E7940, False),
    0x090: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x0AA: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x0CF: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x100: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x125: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x140: ("float_to_string@GOT", 0x64E5BD8, True),
    0x155: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x170: ("sdallocx@GOT", 0x64DF4A0, True),
    0x1A5: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x1C0: ("FloatString::serialize", 0x24A5A00, False),
    0x1E6: ("rmp::encode::str::write_str", 0x25E8750, False),
    0x201: ("rmp::encode::uint::write_uint", 0x25E9C70, False),
    0x221: ("Compound::serialize_field<u64>(timestamp)", 0x260F880, False),
    0x24D: ("Compound::serialize_field<String>", 0x260E1B0, False),
    0x279: ("Compound::serialize_field<bool>", 0x260F110, False),
    0x2A6: ("Compound::serialize_field<FloatString>", 0x260F230, False),
    0x2C2: ("Compound::serialize_field<Vec<FrontendOrder>>(children)", 0x260F920, False),
    0x2EE: ("Compound::serialize_field<bool>", 0x260F110, False),
    0x31A: ("Compound::serialize_field<bool>", 0x260F110, False),
    0x346: ("Compound::serialize_field<String>", 0x260E1B0, False),
    0x373: ("Compound::serialize_field<FloatString>", 0x260F230, False),
    0x39E: ("Compound::serialize_field<Option<Tif>>", 0x260F420, False),
    0x3CC: ("Compound::serialize_field<Option<Cloid>>", 0x260E230, False),
    0x46A: ("sdallocx@GOT", 0x64DF4A0, True),
    0x472: ("_Unwind_Resume@plt", 0x63F0A50, False),
}

sys.path.insert(0, str(REPO / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_hl_node_segments():
    raw = HL_NODE.read_bytes()
    segs = []
    with HL_NODE.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"], seg["p_offset"]))
    return raw, segs


def read_va(raw: bytes, segs: list[tuple[int, int, int]], va: int, length: int) -> bytes:
    for start, end, off in segs:
        if start <= va and va + length <= end:
            foff = off + (va - start)
            return raw[foff : foff + length]
    raise ValueError(f"VA {hex(va)}..{hex(va + length)} not in PT_LOAD")


def rebuild_once(target_dir: Path) -> dict:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.check_call(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=str(HARNESS),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / "hl_node115_orderbook_frontend_order_rmp*.rcgu.o")))
    found = None
    for obj in objs:
        with open(obj, "rb") as f:
            oe = ELFFile(f)
            symtab = oe.get_section_by_name(".symtab")
            if not symtab:
                continue
            for sym in symtab.iter_symbols():
                if "FrontendOrder" in sym.name and "serialize" in sym.name and sym["st_size"] == TARGET_LEN:
                    sec = oe.get_section(sym["st_shndx"])
                    body = sec.data()[sym["st_value"] : sym["st_value"] + TARGET_LEN]
                    rela_sec = oe.get_section_by_name(".rela" + sec.name)
                    rels = []
                    if rela_sec:
                        for r in rela_sec.iter_relocations():
                            off = r["r_offset"] - sym["st_value"]
                            if 0 <= off < TARGET_LEN:
                                rsym = symtab.get_symbol(r["r_info_sym"]).name
                                rels.append(
                                    {
                                        "offset": off,
                                        "kind": int(r["r_info_type"]),
                                        "width": 4,
                                        "addend": int(r["r_addend"]),
                                        "symbol": rsym,
                                    }
                                )
                    rels.sort(key=lambda x: x["offset"])
                    found = (sym.name, body, rels)
                    break
        if found:
            break
    if not found:
        raise RuntimeError("Failed to locate 1142 B FrontendOrder::serialize in compiled .rcgu.o")
    sym_name, body, rels = found

    so_path = target_dir / "release" / "libhl_node115_orderbook_frontend_order_rmp.so"
    cand_img = uc.Image(so_path.read_bytes())
    with so_path.open("rb") as f:
        se = ELFFile(f)
        st = se.get_section_by_name(".symtab")
        c_va = None
        for sym in st.iter_symbols():
            if sym.name == sym_name and sym["st_size"] == TARGET_LEN:
                c_va = int(sym["st_value"])
                break
    if c_va is None:
        raise RuntimeError(f"Symbol {sym_name} not found in linked .so")
    cf = cand_img.frame(c_va)
    target_uc = uc.load_target()
    tf = target_uc.frame(TARGET_START)
    udiffs = uc.differences(cf, tf)
    u_result = "equal" if not udiffs else uc.cause(cf, tf)
    fde_bytes, lsda_bytes = ur.frame_sizes(cf)
    digest = ur.frame_digest(cf)
    return {
        "symbol": sym_name,
        "body": body,
        "body_sha256": sha256_bytes(body),
        "relocations": rels,
        "unwind": {
            "result": u_result,
            "record": digest,
            "fde_bytes": fde_bytes,
            "lsda_bytes": lsda_bytes,
            "target_digest": ur.frame_digest(tf),
        },
    }


def verify_body(body: bytes, rels: list[dict], target_body: bytes, raw: bytes, segs: list) -> dict:
    if len(body) != TARGET_LEN or len(target_body) != TARGET_LEN:
        raise ValueError(f"Length mismatch: cand={len(body)} target={len(target_body)} expected={TARGET_LEN}")
    if len(rels) != len(EXPECTED_LITERALS) + len(EXPECTED_CALLS):
        raise ValueError(f"Reloc count mismatch: got {len(rels)} expected {len(EXPECTED_LITERALS) + len(EXPECTED_CALLS)}")

    mask = bytearray([1] * TARGET_LEN)
    seen_offsets = set()
    sym_to_target = {}
    verified_literals = []
    verified_calls = []

    for r in rels:
        off = r["offset"]
        w = r["width"]
        if w != 4 or off < 0 or off + w > TARGET_LEN:
            raise ValueError(f"Invalid reloc range: {r}")
        if off in seen_offsets:
            raise ValueError(f"Duplicate reloc offset {hex(off)}")
        seen_offsets.add(off)
        if body[off : off + 4] != b"\x00\x00\x00\x00":
            raise ValueError(f"Non-zero unlinked RELA slot at {hex(off)}: {body[off:off+4].hex()}")
        for k in range(4):
            if mask[off + k] == 0:
                raise ValueError(f"Overlapping reloc at {hex(off + k)}")
            mask[off + k] = 0

        disp = struct.unpack_from("<i", target_body, off)[0]
        target_va = TARGET_START + off + 4 + disp

        if off in EXPECTED_LITERALS:
            lit, exp_va = EXPECTED_LITERALS[off]
            if target_va != exp_va:
                raise ValueError(f"Literal {lit!r} at {hex(off)}: VA {hex(target_va)} != {hex(exp_va)}")
            actual = read_va(raw, segs, target_va, len(lit)).decode("ascii")
            if actual != lit:
                raise ValueError(f"Literal bytes at {hex(target_va)}: {actual!r} != {lit!r}")
            verified_literals.append({"offset": off, "target_va": hex(target_va), "literal": lit})
        elif off in EXPECTED_CALLS:
            label, exp_va, is_got = EXPECTED_CALLS[off]
            if target_va != exp_va:
                raise ValueError(f"Call {label} at {hex(off)}: VA {hex(target_va)} != {hex(exp_va)}")
            rk = r["kind"]
            if is_got and rk not in (9, 41, 42):
                raise ValueError(f"GOT call at {hex(off)} has unexpected reloc kind {rk}")
            if not is_got and rk != 4:
                raise ValueError(f"Direct call at {hex(off)} has unexpected reloc kind {rk}")
            sym = r.get("symbol", "")
            if sym:
                if sym in sym_to_target and sym_to_target[sym] != target_va:
                    raise ValueError(f"Split relocation symbol {sym}: {hex(sym_to_target[sym])} vs {hex(target_va)}")
                sym_to_target[sym] = target_va
            verified_calls.append({"offset": off, "target_va": hex(target_va), "callee": label, "got": is_got})
        else:
            raise ValueError(f"Unexpected relocation offset {hex(off)}")

    non_reloc_bytes = sum(mask)
    diffs = [i for i in range(TARGET_LEN) if mask[i] and body[i] != target_body[i]]
    if diffs:
        raise ValueError(f"Non-relocation byte diffs: {len(diffs)} (first at {hex(diffs[0])})")

    return {
        "length": TARGET_LEN,
        "relocation_count": len(rels),
        "relocation_bytes": TARGET_LEN - non_reloc_bytes,
        "non_relocation_bytes": non_reloc_bytes,
        "non_relocation_diffs": 0,
        "relocation_qualified": True,
        "verified_literals": verified_literals,
        "verified_calls": verified_calls,
    }


def check_committed(rebuild: bool = False) -> dict:
    raw, segs = load_hl_node_segments()
    target_body = read_va(raw, segs, TARGET_START, TARGET_LEN)
    rec = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    body = BODIES_BIN.read_bytes()

    if sha256_bytes(target_body) != rec["window"]["target_body_sha256"]:
        raise ValueError("Target body SHA-256 mismatch")
    if sha256_bytes(body) != rec["window"]["body_sha256"]:
        raise ValueError("Candidate bodies.bin SHA-256 mismatch")

    rels = rec["window"]["relocations"]
    stats = verify_body(body, rels, target_body, raw, segs)

    target_uc = uc.load_target()
    u_rec = rec["window"]["unwind"]
    ur.validate_unwind_record(u_rec, TARGET_START, target_uc)
    if u_rec["result"] != "equal":
        raise ValueError(f"Expected unwind result equal, got {u_rec}")

    if rebuild:
        with tempfile.TemporaryDirectory(prefix="ob_fo_pass_a_") as td_a, tempfile.TemporaryDirectory(prefix="ob_fo_pass_b_") as td_b:
            a = rebuild_once(Path(td_a))
            b = rebuild_once(Path(td_b))
            if a["body"] != b["body"]:
                raise ValueError("Dual-rebuild determinism failed: pass A != pass B")
            if a["body"] != body:
                raise ValueError("Rebuilt body differs from committed bodies.bin")
            if a["relocations"] != rels:
                raise ValueError("Rebuilt relocations differ from committed records.json")
            if a["unwind"]["record"] != u_rec["record"] or a["unwind"]["result"] != "equal":
                raise ValueError("Rebuilt unwind differs from committed records.json")

    return stats


def run_self_test() -> int:
    raw, segs = load_hl_node_segments()
    target_body = read_va(raw, segs, TARGET_START, TARGET_LEN)
    rec = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    body = BODIES_BIN.read_bytes()
    rels = rec["window"]["relocations"]
    reloc_offsets = {r["offset"] + k for r in rels for k in range(4)}
    non_reloc_positions = [i for i in range(TARGET_LEN) if i not in reloc_offsets]

    rejected = 0

    def expect_reject(fn, label):
        nonlocal rejected
        try:
            fn()
        except Exception:
            rejected += 1
            return
        raise AssertionError(f"Control was NOT rejected: {label}")

    sample = sorted(set([non_reloc_positions[0], non_reloc_positions[len(non_reloc_positions)//2], non_reloc_positions[-1]] + non_reloc_positions[::25]))
    for pos in sample:
        bad = bytearray(body)
        bad[pos] ^= 0x01
        expect_reject(lambda b=bytes(bad): verify_body(b, rels, target_body, raw, segs), f"flip@{hex(pos)}")

    for r in rels[:5]:
        off = r["offset"]
        bad = bytearray(body)
        bad[off] = 0x90
        expect_reject(lambda b=bytes(bad): verify_body(b, rels, target_body, raw, segs), f"nonzero_rela@{hex(off)}")

    bad_rels = [dict(r) for r in rels]
    bad_rels[0]["offset"] += 1
    expect_reject(lambda: verify_body(body, bad_rels, target_body, raw, segs), "shift_reloc")
    expect_reject(lambda: verify_body(body, rels[:-1], target_body, raw, segs), "drop_reloc")
    expect_reject(lambda: verify_body(body[:-1], rels, target_body, raw, segs), "truncate_body")

    bad_got = [dict(r) for r in rels]
    for r in bad_got:
        if r["offset"] == 0x140:
            r["kind"] = 4
    expect_reject(lambda: verify_body(body, bad_got, target_body, raw, segs), "bad_got_kind")

    bad_tgt = bytearray(target_body)
    bad_tgt[0x083] ^= 0x01
    expect_reject(lambda: verify_body(body, rels, bytes(bad_tgt), raw, segs), "bad_target_disp")

    target_uc = uc.load_target()
    bad_u = dict(rec["window"]["unwind"])
    bad_u["record"] = "0" * 16
    expect_reject(lambda: ur.validate_unwind_record(bad_u, TARGET_START, target_uc), "bad_unwind_digest")

    bad_u2 = dict(rec["window"]["unwind"])
    bad_u2["lsda_bytes"] = 0
    expect_reject(lambda: ur.validate_unwind_record(bad_u2, TARGET_START, target_uc), "bad_unwind_lsda")

    return rejected


def write_outputs() -> dict:
    raw, segs = load_hl_node_segments()
    target_body = read_va(raw, segs, TARGET_START, TARGET_LEN)
    with tempfile.TemporaryDirectory(prefix="ob_fo_gen_a_") as td_a, tempfile.TemporaryDirectory(prefix="ob_fo_gen_b_") as td_b:
        a = rebuild_once(Path(td_a))
        b = rebuild_once(Path(td_b))
    if a["body"] != b["body"] or a["relocations"] != b["relocations"]:
        raise RuntimeError("Non-deterministic offline rebuild: pass A != pass B")
    stats = verify_body(a["body"], a["relocations"], target_body, raw, segs)

    BODIES_BIN.write_bytes(a["body"])
    rustc_v = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip().splitlines()[0]
    rec = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": "#3915",
        "component": "orderbook",
        "target": "node115",
        "target_binary_sha256": TARGET_NODE115_SHA256,
        "rustc": rustc_v,
        "profile": {
            "opt_level": 3,
            "codegen_units": 16,
            "lto": "thin",
            "overflow_checks": True,
            "crate_type": "cdylib",
        },
        "determinism": {
            "pass_a_body_sha256": a["body_sha256"],
            "pass_b_body_sha256": b["body_sha256"],
            "equal": True,
        },
        "window": {
            "id": "node115-orderbook-frontend-order-rmp-25ddab0",
            "start": TARGET_START,
            "end": TARGET_END,
            "start_hex": hex(TARGET_START),
            "end_hex": hex(TARGET_END),
            "length": TARGET_LEN,
            "symbol": a["symbol"],
            "target_body_sha256": sha256_bytes(target_body),
            "body_sha256": a["body_sha256"],
            "relocation_count": stats["relocation_count"],
            "relocation_bytes": stats["relocation_bytes"],
            "non_relocation_bytes": stats["non_relocation_bytes"],
            "non_relocation_diffs": 0,
            "relocation_qualified": True,
            "relocations": a["relocations"],
            "verified_literals": stats["verified_literals"],
            "verified_calls": stats["verified_calls"],
            "unwind": {
                "result": a["unwind"]["result"],
                "record": a["unwind"]["record"],
                "fde_bytes": a["unwind"]["fde_bytes"],
                "lsda_bytes": a["unwind"]["lsda_bytes"],
                "evidence": f"research/work-items/{HERE.name}/records.json",
                "harness": f"research/work-items/{HERE.name}/harness",
                "symbol": a["symbol"],
            },
        },
    }
    RECORDS_JSON.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.write:
        rec = write_outputs()
        w = rec["window"]
        u = w["unwind"]
        print(
            f"WRITE PASS: 0x25ddab0..0x25ddf26 ({w['length']} B, "
            f"{w['non_relocation_diffs']}/{w['non_relocation_bytes']} non-reloc diffs, "
            f"{w['relocation_count']} relocs, unwind {u['result']} fde={u['fde_bytes']} lsda={u['lsda_bytes']}, pass A == pass B)"
        )
    if args.check or args.rebuild:
        stats = check_committed(rebuild=args.rebuild)
        mode = "REBUILD+CHECK" if args.rebuild else "CHECK"
        print(
            f"{mode} PASS: 0x25ddab0..0x25ddf26 ({stats['length']} B, "
            f"0/{stats['non_relocation_bytes']} non-reloc diffs, "
            f"{stats['relocation_count']} relocs, 16 literals, 27 calls, unwind equal)"
        )
    if args.self_test:
        n = run_self_test()
        print(f"SELF-TEST PASS: {n} negative controls rejected")


if __name__ == "__main__":
    main()
