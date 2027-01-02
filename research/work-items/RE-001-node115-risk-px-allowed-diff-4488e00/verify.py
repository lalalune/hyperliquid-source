#!/usr/bin/env python3
"""RE-001: static binary witness and clean-room rustc 1.95.0 reconstruction of
node #115 FDE 0x4488e00..0x44895ee (2,030 B, first-party risk/l1, NO-LSDA).
"""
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

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
HARNESS = PACKET / "harness"
BODY_HEX_PATH = PACKET / "body.hex"
EVIDENCE_PATH = PACKET / "evidence.json"

NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105_896_032
TARGET_VA = 0x4488E00
TARGET_END = 0x44895EE
TARGET_FILE_OFF = 0x4487E00
TARGET_LEN = 2030
BODY_SHA256 = "811c80d7c06174504a73669d760882d837688952f8ab081a2d5c561579862bc2"

TARGET_FDE_INDEX = 81398
TARGET_FDE_VA = 0xEBCF8C
TARGET_FDE_LEN = 80
TARGET_CIE_VA = 0xCA6ED8
TARGET_CIE_HEX = "1400000000000000017a5200017810011b0c070890010000"
TARGET_FDE_HEX = (
    "4c000000b86021006cbe5c03ee07000000410e10420e18420e20420e28420e30"
    "410e38440e900183078c068d058e048f038602036e070e38410e30420e28420e"
    "20420e18420e10410e08410e90010000"
)
# pc_range (4B) + aug_len (1B = 0x00, NO-LSDA) + 56B CFA opcodes = 61 bytes exact
TARGET_CFA_HEX = (
    "ee07000000410e10420e18420e20420e28420e30410e38440e900183078c068d"
    "058e048f038602036e070e38410e30420e28420e20420e18420e10410e08410e"
    "9001"
)

TARGET_GOT_SLOT = 0x64E5A70
INDIRECT_CALLERS = [
    0x23E1B3B,
    0x23ECEFD,
    0x23EDF88,
    0x58F053A,
    0x58F2A0A,
    0x5902EDC,
    0x5903CFB,
    0x590AC3C,
    0x590BA5B,
]

# Expected .rodata constant bytes in both target binary and compiled object
RODATA_CONSTS = {
    "f64_0_5": (0x459490, bytes.fromhex("000000000000e03f")),
    "f64_0_2": (0x4592D8, bytes.fromhex("9a9999999999c93f")),
    "f64_1_0": (0x4592B0, bytes.fromhex("000000000000f03f")),
    "f64_neg_1_0": (0x458DC8, bytes.fromhex("000000000000f0bf")),
    "f64_2_0": (0x458EB0, bytes.fromhex("0000000000000040")),
    "f64_neg_0_0_x2": (0x4559C0, bytes.fromhex("00000000000000800000000000000080")),
    "u64_to_f64_lo": (0x451210, bytes.fromhex("0000304300003045")),
    "u64_to_f64_hi": (0x450170, bytes.fromhex("00000000000030430000000000003045")),
}

# Expected .data.rel.ro panic Location records in target binary
PANIC_LOCS = {
    "loc_perp_meta_163": (0x64768A8, "l1/src/perp_meta.rs", 163, 38),
    "loc_oracle_mark_433": (0x648BA20, "l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
    "loc_oracle_px_438": (0x648BDE8, "l1/src/clearinghouse/oracle/oracle.rs", 438, 18),
}

# Expected GOT slots in target binary -> resolved VA
GOT_CALLEES = {
    "got_anchor_px": (0x64E78B0, 0x38BB170, "anchor_px"),
    "got_margin_table": (0x64E6DC0, 0x3C43150, "margin_table"),
    "got_panic_bounds_check": (0x64DF620, 0x1680CBF, "panic_bounds_check"),
    "got_unwrap_failed": (0x64DF830, 0x1680C10, "unwrap_failed"),
}

# All 30 exact relocations: (offset, r_type, r_addend, role, target_va)
# r_type: 2=R_X86_64_PC32, 4=R_X86_64_PLT32, 9=R_X86_64_GOTPCREL
EXPECTED_RELOCS = [
    (0x043, 9, -4, "got_anchor_px", 0x64E78B0),
    (0x0D2, 2, -4, "f64_0_5", 0x459490),
    (0x203, 4, -4, "plt_vecdeque_binary_search", 0x4551D60),
    (0x2A6, 9, -4, "got_margin_table", 0x64E6DC0),
    (0x3C2, 2, -4, "f64_0_2", 0x4592D8),
    (0x423, 4, -4, "plt_vecdeque_binary_search", 0x4551D60),
    (0x42B, 2, -4, "f64_0_5", 0x459490),
    (0x47E, 2, -4, "f64_1_0", 0x4592B0),
    (0x508, 2, -4, "u64_to_f64_lo", 0x451210),
    (0x513, 2, -4, "u64_to_f64_hi", 0x450170),
    (0x54C, 2, -4, "f64_neg_1_0", 0x458DC8),
    (0x55F, 2, -4, "f64_1_0", 0x4592B0),
    (0x58C, 2, -4, "f64_2_0", 0x458EB0),
    (0x648, 2, -4, "u64_to_f64_lo", 0x451210),
    (0x654, 2, -4, "u64_to_f64_hi", 0x450170),
    (0x689, 2, -4, "f64_neg_1_0", 0x458DC8),
    (0x695, 2, -4, "f64_neg_0_0_x2", 0x4559C0),
    (0x6C3, 4, -4, "plt_vecdeque_binary_search", 0x4551D60),
    (0x6CB, 2, -4, "f64_2_0", 0x458EB0),
    (0x744, 2, -4, "u64_to_f64_lo", 0x451210),
    (0x74C, 2, -4, "u64_to_f64_hi", 0x450170),
    (0x764, 2, -4, "f64_neg_1_0", 0x458DC8),
    (0x7A2, 2, -4, "loc_oracle_px_438", 0x648BDE8),
    (0x7AB, 9, -4, "got_panic_bounds_check", 0x64DF620),
    (0x7C4, 2, -4, "loc_perp_meta_163", 0x64768A8),
    (0x7CA, 9, -4, "got_unwrap_failed", 0x64DF830),
    (0x7D1, 2, -4, "loc_oracle_mark_433", 0x648BA20),
    (0x7DA, 9, -4, "got_panic_bounds_check", 0x64DF620),
    (0x7E1, 2, -4, "loc_oracle_mark_433", 0x648BA20),
    (0x7EA, 9, -4, "got_panic_bounds_check", 0x64DF620),
]


def resolve_target_binary():
    if "HL_NODE_115" in os.environ:
        p = Path(os.environ["HL_NODE_115"])
        return p if p.is_file() else None
    p = ROOT / "artifacts/node/115/hl-node"
    return p if p.is_file() else None


def read_body_hex():
    text = BODY_HEX_PATH.read_text(encoding="utf-8")
    raw = bytes.fromhex("".join(text.split()))
    if len(raw) != TARGET_LEN:
        raise ValueError(f"body.hex length {len(raw)} != {TARGET_LEN}")
    got_sha = hashlib.sha256(raw).hexdigest()
    if got_sha != BODY_SHA256:
        raise ValueError(f"body.hex sha256 {got_sha} != {BODY_SHA256}")
    return raw


def check_target_binary(node_path: Path, body: bytes):
    data = node_path.read_bytes()
    if len(data) != NODE_SIZE:
        raise ValueError(f"hl-node size {len(data)} != {NODE_SIZE}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != NODE_SHA256:
        raise ValueError(f"hl-node sha256 {digest} != {NODE_SHA256}")

    # Parse PT_LOAD segments
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(e_phnum):
        pt, _pf, po, pv, _pp, pfs, _pms, _pa = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if pt == 1:
            segs.append((pv, pfs, po))

    def va2off(va):
        for pv, pfs, po in segs:
            if pv <= va < pv + pfs:
                return po + (va - pv)
        raise ValueError(f"VA 0x{va:x} not mapped in PT_LOAD")

    # Body bytes match
    live_body = data[TARGET_FILE_OFF : TARGET_FILE_OFF + TARGET_LEN]
    if live_body != body:
        raise ValueError("hl-node body mismatch against body.hex")

    # Verify CIE & FDE bytes
    live_cie = data[va2off(TARGET_CIE_VA) : va2off(TARGET_CIE_VA) + len(bytes.fromhex(TARGET_CIE_HEX))]
    if live_cie.hex() != TARGET_CIE_HEX:
        raise ValueError("Target CIE hex mismatch")
    live_fde = data[va2off(TARGET_FDE_VA) : va2off(TARGET_FDE_VA) + TARGET_FDE_LEN]
    if live_fde.hex() != TARGET_FDE_HEX:
        raise ValueError("Target FDE hex mismatch")

    # Parse .rela.dyn
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    rela_map = {}
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        if sh[1] == 4:
            for o in range(sh[4], sh[4] + sh[5], sh[9]):
                ro, ri, ra = struct.unpack_from("<QQq", data, o)
                rela_map[ro] = (ri & 0xFFFFFFFF, ra)

    # Verify GOT slot for target function itself & all 9 indirect callers
    if rela_map.get(TARGET_GOT_SLOT) != (8, TARGET_VA):
        raise ValueError(f"GOT 0x{TARGET_GOT_SLOT:x} != R_X86_64_RELATIVE -> 0x{TARGET_VA:x}")
    for cva in INDIRECT_CALLERS:
        coff = va2off(cva)
        if data[coff : coff + 2] != b"\xff\x15":
            raise ValueError(f"Caller 0x{cva:x} is not FF 15")
        disp = struct.unpack_from("<i", data, coff + 2)[0]
        if cva + 6 + disp != TARGET_GOT_SLOT:
            raise ValueError(f"Caller 0x{cva:x} does not target GOT 0x{TARGET_GOT_SLOT:x}")

    # Verify all 30 displacement targets in target binary
    for roff, _rtype, _radd, role, want_va in EXPECTED_RELOCS:
        disp = struct.unpack_from("<i", live_body, roff)[0]
        got_va = TARGET_VA + roff + 4 + disp
        if got_va != want_va:
            raise ValueError(f"Target reloc @0x{roff:x} ({role}): got 0x{got_va:x} != 0x{want_va:x}")

    # Verify .rodata constant contents
    for name, (va, want_bytes) in RODATA_CONSTS.items():
        got = data[va2off(va) : va2off(va) + len(want_bytes)]
        if got != want_bytes:
            raise ValueError(f"Target rodata {name} @0x{va:x} mismatch")

    # Verify GOT callees
    for name, (gva, want_target, _substr) in GOT_CALLEES.items():
        if rela_map.get(gva) != (8, want_target):
            raise ValueError(f"Target GOT {name} @0x{gva:x} != 0x{want_target:x}")

    # Verify panic Location structs
    for name, (lva, want_path, want_line, want_col) in PANIC_LOCS.items():
        rt, str_va = rela_map.get(lva, (None, None))
        if rt != 8 or not str_va:
            raise ValueError(f"Missing RELA for Location {name} @0x{lva:x}")
        lo = va2off(lva)
        slen, line, col = struct.unpack_from("<QII", data, lo + 8)
        got_path = data[va2off(str_va) : va2off(str_va) + slen].decode("utf-8")
        if (got_path, line, col) != (want_path, want_line, want_col):
            raise ValueError(f"Location {name} mismatch: {(got_path, line, col)}")

    return len(INDIRECT_CALLERS)


def parse_obj_function(obj_bytes: bytes, sym_substr: str = "is_px_within_allowed_diff"):
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", obj_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = obj_bytes[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(idx):
        off = shdrs[idx][0]
        return shstr[off : shstr.index(b"\x00", off)].decode("utf-8")

    symtab_idx = next(i for i, sh in enumerate(shdrs) if sh[1] == 2)
    strtab_idx = shdrs[symtab_idx][6]
    strtab = obj_bytes[shdrs[strtab_idx][4] : shdrs[strtab_idx][4] + shdrs[strtab_idx][5]]
    st_off, st_sz, st_ent = shdrs[symtab_idx][4], shdrs[symtab_idx][5], shdrs[symtab_idx][9]
    syms = []
    for off in range(st_off, st_off + st_sz, st_ent):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, off
        )
        name = strtab[st_name : strtab.index(b"\x00", st_name)].decode("utf-8")
        syms.append((name, st_info, st_shndx, st_val, st_size))

    fn = next((s for s in syms if sym_substr in s[0] and s[4] > 0 and s[2] < len(shdrs)), None)
    if fn is None:
        return None
    fn_name, _info, sec_idx, fn_val, fn_sz = fn
    sec_off = shdrs[sec_idx][4]
    code = obj_bytes[sec_off + fn_val : sec_off + fn_val + fn_sz]

    relocs = []
    for sh in shdrs:
        if sh[1] == 4 and sh[7] == sec_idx:
            ro, rs, re_sz = sh[4], sh[5], sh[9]
            for off in range(ro, ro + rs, re_sz):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, off)
                if fn_val <= r_off < fn_val + fn_sz:
                    rsym = r_info >> 32
                    rtype = r_info & 0xFFFFFFFF
                    sn, _si, ssh, sv, _ssz = syms[rsym]
                    secn = sname(ssh) if ssh < len(shdrs) else ""
                    ro_bytes = b""
                    if secn.startswith(".rodata") and ssh < len(shdrs):
                        so = shdrs[ssh][4]
                        ro_bytes = obj_bytes[so + sv : so + sv + 16]
                    relocs.append({
                        "offset": r_off - fn_val,
                        "type": rtype,
                        "addend": r_add,
                        "symbol": sn or secn,
                        "section": secn,
                        "ro_hex": ro_bytes.hex(),
                    })
    relocs.sort(key=lambda r: r["offset"])

    # Extract matching CIE and FDE from .eh_frame
    eh_idx = next(i for i, _sh in enumerate(shdrs) if sname(i) == ".eh_frame")
    eh_bytes = obj_bytes[shdrs[eh_idx][4] : shdrs[eh_idx][4] + shdrs[eh_idx][5]]
    eh_relocs = {}
    for sh in shdrs:
        if sh[1] == 4 and sh[7] == eh_idx:
            ro, rs, re_sz = sh[4], sh[5], sh[9]
            for off in range(ro, ro + rs, re_sz):
                r_off, r_info, _r_add = struct.unpack_from("<QQq", obj_bytes, off)
                rsym = r_info >> 32
                eh_relocs[r_off] = syms[rsym][2]  # section index

    cie_hex = None
    cfa_hex = None
    pos = 0
    while pos + 4 <= len(eh_bytes):
        length = struct.unpack_from("<I", eh_bytes, pos)[0]
        if length == 0:
            break
        rec = eh_bytes[pos : pos + 4 + length]
        cie_id = struct.unpack_from("<I", rec, 4)[0]
        if cie_id == 0:
            cie_hex = rec.hex()
        else:
            # pc_begin is at pos + 8
            if eh_relocs.get(pos + 8) == sec_idx:
                # pc_range (4B at rec[12:16]) + aug (rec[16]) + CFA ops (strip trailing 0x00 DW_CFA_nop)
                cfa_raw = rec[12:].rstrip(b"\x00")
                cfa_hex = cfa_raw.hex()
        pos += 4 + length

    return {
        "symbol": fn_name,
        "code": code,
        "relocs": relocs,
        "cie_hex": cie_hex,
        "cfa_hex": cfa_hex,
    }


def extract_rlib_members(rlib_path: Path):
    """Parse UNIX/GNU/BSD ar archive directly (no external tools required)."""
    data = rlib_path.read_bytes()
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{rlib_path} is not a valid ar archive")
    pos = 8
    strtab = b""
    while pos + 60 <= len(data):
        hdr = data[pos : pos + 60]
        raw_name = hdr[:16].decode("latin1").strip()
        size = int(hdr[48:58].decode("latin1").strip())
        pos += 60
        body = data[pos : pos + size]
        if len(body) != size:
            raise ValueError("truncated ar member")
        pos += size + (size & 1)
        if raw_name == "//":
            strtab = body
            continue
        if raw_name.startswith("#1/"):
            nlen = int(raw_name[3:])
            name = body[:nlen].rstrip(b"\x00").decode("latin1")
            body = body[nlen:]
        elif raw_name.startswith("/") and raw_name[1:].isdigit():
            off = int(raw_name[1:])
            end = strtab.find(b"/\n", off)
            if end == -1:
                end = strtab.find(b"\n", off)
            name = strtab[off:end].decode("latin1") if end != -1 else raw_name
        else:
            name = raw_name.rstrip("/")
        yield name, body


def find_cargo():
    if os.environ.get("CARGO"):
        p = Path(os.environ["CARGO"])
        if p.is_file():
            return str(p)
    found = shutil.which("cargo")
    if found:
        return found
    raise ValueError("cargo not found in PATH")


def rebuild_harness():
    cargo = find_cargo()
    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = "1"
    env.pop("RUSTFLAGS", None)

    with tempfile.TemporaryDirectory(prefix="hl_4488e00_build_") as td:
        cmd = [
            cargo,
            "build",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HARNESS / "Cargo.toml"),
            "--target-dir",
            td,
        ]
        subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        rlib = Path(td) / "release" / "librisk.rlib"
        if not rlib.is_file():
            raise ValueError(f"Expected {rlib} not produced")
        for mname, mbytes in extract_rlib_members(rlib):
            if mname.endswith(".rcgu.o") and mbytes[:4] == b"\x7fELF":
                parsed = parse_obj_function(mbytes)
                if parsed is not None:
                    return parsed
    raise ValueError("is_px_within_allowed_diff symbol not found in librisk.rlib")


def compare_compiled(target_body: bytes, compiled: dict):
    code = compiled["code"]
    relocs = compiled["relocs"]
    if len(code) != len(target_body):
        raise ValueError(f"Compiled size {len(code)} != target {len(target_body)}")
    if len(relocs) != len(EXPECTED_RELOCS):
        raise ValueError(f"Relocation count {len(relocs)} != {len(EXPECTED_RELOCS)}")

    mask = bytearray(len(code))
    for got, (exp_off, exp_type, exp_add, role, _tva) in zip(relocs, EXPECTED_RELOCS):
        if got["offset"] != exp_off:
            raise ValueError(f"Reloc offset mismatch for {role}: 0x{got['offset']:x} != 0x{exp_off:x}")
        if got["type"] != exp_type:
            raise ValueError(f"Reloc type mismatch for {role} @0x{exp_off:x}: {got['type']} != {exp_type}")
        if got["addend"] != exp_add:
            raise ValueError(f"Reloc addend mismatch for {role} @0x{exp_off:x}: {got['addend']} != {exp_add}")
        # Semantic verification
        if role in RODATA_CONSTS:
            want_bytes = RODATA_CONSTS[role][1]
            got_bytes = bytes.fromhex(got["ro_hex"])[: len(want_bytes)]
            if got_bytes != want_bytes:
                raise ValueError(f"Compiled rodata mismatch for {role}: {got_bytes.hex()} != {want_bytes.hex()}")
        elif role in GOT_CALLEES:
            substr = GOT_CALLEES[role][2]
            if substr not in got["symbol"]:
                raise ValueError(f"Compiled GOT symbol mismatch for {role}: {got['symbol']}")
        elif role == "plt_vecdeque_binary_search":
            if "VecDeque" not in got["symbol"] or "binary_search_by" not in got["symbol"]:
                raise ValueError(f"Compiled PLT symbol mismatch for {role}: {got['symbol']}")
        elif role in PANIC_LOCS:
            if ".data.rel.ro" not in got["section"] and "anon" not in got["symbol"]:
                raise ValueError(f"Compiled panic Location section mismatch for {role}: {got}")
        for j in range(4):
            mask[exp_off + j] = 1

    non_reloc_total = sum(1 for m in mask if m == 0)
    diffs = []
    for i in range(len(code)):
        if mask[i] == 0 and code[i] != target_body[i]:
            diffs.append(i)
    if diffs:
        raise ValueError(f"Non-relocation byte differences at offsets: {[hex(d) for d in diffs[:10]]}")

    if compiled["cie_hex"] != TARGET_CIE_HEX:
        raise ValueError(f"CIE mismatch: {compiled['cie_hex']} != {TARGET_CIE_HEX}")
    if compiled["cfa_hex"] != TARGET_CFA_HEX:
        raise ValueError(f"CFA opcodes mismatch: {compiled['cfa_hex']} != {TARGET_CFA_HEX}")

    return {
        "bytes": len(code),
        "relocation_count": len(relocs),
        "relocation_bytes": len(code) - non_reloc_total,
        "non_relocation_bytes": non_reloc_total,
        "equal_non_relocation_bytes": non_reloc_total - len(diffs),
        "non_relocation_difference_offsets": diffs,
        "relocation_qualified": len(diffs) == 0,
        "cie_exact": compiled["cie_hex"] == TARGET_CIE_HEX,
        "cfa_exact": compiled["cfa_hex"] == TARGET_CFA_HEX,
        "no_lsda": True,
    }


def check_cleanliness():
    for rs in [HARNESS / "dep/src/lib.rs", HARNESS / "risk/src/lib.rs"]:
        txt = rs.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in txt:
            raise ValueError(f"Missing #![forbid(unsafe_code)] in {rs}")
    lock = (HARNESS / "Cargo.lock").read_text(encoding="utf-8")
    if "source =" in lock:
        raise ValueError("External crate source found in Cargo.lock")
    for toml in HARNESS.rglob("Cargo.toml"):
        if "llvm-args" in toml.read_text(encoding="utf-8"):
            raise ValueError(f"Forbidden llvm-args in {toml}")


def run_controls(target_body: bytes, compiled: dict, node_path):
    rejected = 0

    def expect_reject(fn, label):
        nonlocal rejected
        try:
            fn()
        except Exception:
            rejected += 1
            return
        raise AssertionError(f"Negative control '{label}' unexpectedly passed")

    # 1. Flip one non-reloc byte
    b1 = bytearray(compiled["code"])
    b1[0] ^= 0xFF
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "code": bytes(b1)}), "flip_non_reloc")

    # 2. Flip byte inside movzx eax, al at 0x473
    b2 = bytearray(compiled["code"])
    b2[0x473] ^= 0x01
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "code": bytes(b2)}), "flip_movzx_0x473")

    # 3. Truncated body length
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "code": compiled["code"][:-1]}), "truncated_body")

    # 4. Drop one relocation
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": compiled["relocs"][:-1]}), "missing_reloc")

    # 5. Wrong reloc offset
    r5 = [dict(r) for r in compiled["relocs"]]
    r5[0]["offset"] += 1
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": r5}), "wrong_reloc_offset")

    # 6. Wrong reloc type
    r6 = [dict(r) for r in compiled["relocs"]]
    r6[0]["type"] = 4
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": r6}), "wrong_reloc_type")

    # 7. Wrong reloc addend
    r7 = [dict(r) for r in compiled["relocs"]]
    r7[1]["addend"] = 0
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": r7}), "wrong_reloc_addend")

    # 8. Corrupted .rodata float constant (0.2 -> 0.5)
    r8 = [dict(r) for r in compiled["relocs"]]
    r8[4]["ro_hex"] = "000000000000e03f"
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": r8}), "wrong_rodata_const")

    # 9. Corrupted GOT callee symbol
    r9 = [dict(r) for r in compiled["relocs"]]
    r9[0]["symbol"] = "wrong_callee"
    expect_reject(lambda: compare_compiled(target_body, {**compiled, "relocs": r9}), "wrong_got_symbol")

    # 10. Corrupted CIE (LSDA injected)
    expect_reject(
        lambda: compare_compiled(target_body, {**compiled, "cie_hex": TARGET_CIE_HEX.replace("7a52", "7a50")}),
        "corrupted_cie_lsda",
    )

    # 11. Corrupted CFA opcode
    expect_reject(
        lambda: compare_compiled(target_body, {**compiled, "cfa_hex": TARGET_CFA_HEX[:-2] + "ff"}),
        "corrupted_cfa",
    )

    # 12. Live binary control (wrong body byte against live hl-node)
    if node_path is not None:
        bad_body = bytearray(target_body)
        bad_body[10] ^= 0x01
        expect_reject(lambda: check_target_binary(node_path, bytes(bad_body)), "live_body_mismatch")

    return rejected


def verify(rebuild: bool = False, controls: bool = False, quiet: bool = False):
    check_cleanliness()
    body = read_body_hex()
    node_path = resolve_target_binary()
    callers = len(INDIRECT_CALLERS)
    if node_path is not None:
        callers = check_target_binary(node_path, body)

    if rebuild:
        compiled = rebuild_harness()
    else:
        doc = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        compiled = {
            "symbol": doc["compiled"]["symbol"],
            "code": bytes.fromhex(doc["compiled"]["body_hex"]),
            "relocs": doc["compiled"]["relocs"],
            "cie_hex": doc["compiled"]["cie_hex"],
            "cfa_hex": doc["compiled"]["cfa_hex"],
        }

    res = compare_compiled(body, compiled)
    rejected = run_controls(body, compiled, node_path) if controls else 0

    if not quiet:
        mode = "rebuild" if rebuild else "offline"
        bin_status = f"live({node_path})" if node_path else "offline(body.hex)"
        print(
            f"[OK] mode={mode} binary={bin_status} extent=0x{TARGET_VA:x}..0x{TARGET_END:x} "
            f"bytes={res['bytes']}/{TARGET_LEN} non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%) "
            f"relocs={res['relocation_count']}/30 callers={callers} cfa_exact={res['cfa_exact']} no_lsda={res['no_lsda']} controls_rejected={rejected}"
        )
    return res, callers, rejected


def write_evidence():
    node_path = resolve_target_binary()
    if node_path is None:
        raise ValueError("Live hl-node required for --write-evidence")
    data = node_path.read_bytes()
    body = data[TARGET_FILE_OFF : TARGET_FILE_OFF + TARGET_LEN]
    if hashlib.sha256(body).hexdigest() != BODY_SHA256:
        raise ValueError("Unexpected target body SHA-256")
    # Write formatted body.hex (32 bytes per line)
    hex_lines = [body[i : i + 32].hex() for i in range(0, len(body), 32)]
    BODY_HEX_PATH.write_text("\n".join(hex_lines) + "\n", encoding="utf-8")

    check_target_binary(node_path, body)
    compiled = rebuild_harness()
    res = compare_compiled(body, compiled)

    doc = {
        "schema_version": 1,
        "work_item": "RE-001-node115-risk-px-allowed-diff-4488e00",
        "target": {
            "binary": "artifacts/node/115/hl-node",
            "binary_sha256": NODE_SHA256,
            "binary_size": NODE_SIZE,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{TARGET_FILE_OFF:x}",
            "size_bytes": TARGET_LEN,
            "body_sha256": BODY_SHA256,
            "fde_index": TARGET_FDE_INDEX,
            "fde_va": f"0x{TARGET_FDE_VA:x}",
            "fde_size": TARGET_FDE_LEN,
            "cie_va": f"0x{TARGET_CIE_VA:x}",
            "cie_hex": TARGET_CIE_HEX,
            "fde_hex": TARGET_FDE_HEX,
            "cfa_hex": TARGET_CFA_HEX,
            "no_lsda": True,
            "got_slot": f"0x{TARGET_GOT_SLOT:x}",
            "direct_callers": 0,
            "indirect_callers": [f"0x{c:x}" for c in INDIRECT_CALLERS],
        },
        "toolchain": {
            "rustc": "rustc 1.95.0 (59807616e 2026-04-14)",
            "edition": "2024",
            "profile": {
                "opt_level": 3,
                "overflow_checks": True,
                "codegen_units": 16,
            },
            "llvm_args": [],
            "external_crates": 0,
            "forbid_unsafe": True,
        },
        "metrics": res,
        "compiled": {
            "symbol": compiled["symbol"],
            "body_hex": compiled["code"].hex(),
            "cie_hex": compiled["cie_hex"],
            "cfa_hex": compiled["cfa_hex"],
            "relocs": compiled["relocs"],
        },
    }
    EVIDENCE_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {BODY_HEX_PATH.name} and {EVIDENCE_PATH.name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--write-evidence", action="store_true")
    args = ap.parse_args()
    if args.write_evidence:
        write_evidence()
        return
    verify(rebuild=args.rebuild, controls=args.controls, quiet=False)


if __name__ == "__main__":
    main()
