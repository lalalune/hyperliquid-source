#!/usr/bin/env python3
"""RE-001: node #115 FDE 0x44889f0..0x4488dfb (1,035 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of
first-party `risk` perpetual fill `closed_pnl` + direction string helper
(`"Open Long"`, `"Open Short"`, `"Short > Long"`, `"Long > Short"`,
`"Close Short"`, `"Close Long"`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 1,035/1,035 B extent, 919/919
non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 29/29 relocation operands resolved
against node #115, all 6 direction strings + `POW10` `[f64; 256]` tables +
`Result::unwrap()` message verified, exact CFA unwind program, and NO-LSDA.
Does not edit research/byte-windows.json or any pinned repository file.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    override = os.environ.get("HL_REPO_ROOT")
    if override and (Path(override) / "tools/byte_progress.py").is_file():
        return Path(override)
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
WORK_ITEM = "RE-001-node115-fill-closed-pnl-dir-44889f0"
BIN_NAME = "fill_closed_pnl_dir_44889f0"
FUNC_NEEDLE = "4risk18closed_pnl_and_dir"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x44889F0
TARGET_END = 0x4488DFB
TARGET_SIZE = TARGET_END - TARGET_VA  # 1,035 B
TARGET_FILE_OFFSET = 0x44879F0
TARGET_FDE_IDX = 81397
TARGET_FDE_VA = 0xEBCF40
TARGET_CIE_VA = 0xCA6ED8
TARGET_BODY_SHA256 = "1a102abb38c8287803afe9fe302596949d41a52317a7ac1a23c6a60ce8db1ba0"
COMPILED_BODY_SHA256 = "e7b0f843279c5da45a613c566ee308cdb1540c6ce69d2822cd46ad966267786b"
GOT_SLOT_VA = 0x64EAAD0
INDIRECT_CALL_SITES = [0x545FD95]
CALLER_VA_START = 0x545FA30
CALLER_VA_END = 0x5460922
CALLER_FDE_IDX = 106450
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_CFA_OPS = [
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 48",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 56",
    "DW_CFA_advance_loc: 4",
    "DW_CFA_def_cfa_offset: 112",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 817",
    "DW_CFA_def_cfa_offset: 56",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 48",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 8",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 112",
]

EXPECTED_RODATA_BYTES = {
    "str_open_short": (0x7D2541, b"Open Short"),
    "str_open_long": (0x7D2538, b"Open Long"),
    "str_close_long": (0x7D256E, b"Close Long"),
    "str_close_short": (0x7D2563, b"Close Short"),
    "str_long_to_short": (0x7D2557, b"Long > Short"),
    "str_short_to_long": (0x7D254B, b"Short > Long"),
    "str_result_unwrap": (0x7D3212, b"called `Result::unwrap()` on an `Err` value"),
}

EXPECTED_LOC_FILES = {
    "loc_perp_meta_unwrap": (0x64768A8, 0x437DF7, b"l1/src/perp_meta.rs"),
    "loc_impl_sz_overflow": (0x648BA08, 0x446E52, b"l1/src/qtys/impl_sz.rs"),
    "loc_qtys_try_from": (0x648B9F0, 0x435910, b"l1/src/qtys/mod.rs"),
    "loc_perp_meta_sub_ovf": (0x6478258, 0x437DF7, b"l1/src/perp_meta.rs"),
}

# (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
RELOC_SPECS = [
    (147, 2, 4, -4, "rodata_u64_to_f64_bias_1", 0x451210, 0x451210),
    (155, 2, 4, -4, "rodata_u64_to_f64_sub_1", 0x450170, 0x450170),
    (174, 2, 4, -4, "rodata_pow10_sz_1", 0x7C8B68, 0x7C8B68),
    (285, 2, 4, -4, "rodata_u64_to_f64_bias_2", 0x451210, 0x451210),
    (293, 2, 4, -4, "rodata_u64_to_f64_sub_2", 0x450170, 0x450170),
    (317, 2, 4, -4, "rodata_pow10_px_1", 0x7BB520, 0x7BB520),
    (566, 2, 4, -4, "rodata_u64_to_f64_bias_3", 0x451210, 0x451210),
    (577, 2, 4, -4, "rodata_u64_to_f64_sub_3", 0x450170, 0x450170),
    (596, 2, 4, -4, "rodata_pow10_px_2", 0x7BB520, 0x7BB520),
    (646, 2, 4, -4, "rodata_u64_to_f64_bias_4", 0x451210, 0x451210),
    (654, 2, 4, -4, "rodata_u64_to_f64_sub_4", 0x450170, 0x450170),
    (673, 2, 4, -4, "rodata_pow10_sz_2", 0x7C8B68, 0x7C8B68),
    (697, 2, 4, -4, "rodata_f64_sign_mask", 0x4559C0, 0x4559C0),
    (770, 2, 4, -4, "str_open_short", 0x7D2541, 0x7D2541),
    (777, 2, 4, -4, "str_open_long", 0x7D2538, 0x7D2538),
    (794, 2, 4, -4, "str_close_long", 0x7D256E, 0x7D256E),
    (801, 2, 4, -4, "str_close_short", 0x7D2563, 0x7D2563),
    (845, 2, 4, -4, "str_long_to_short", 0x7D2557, 0x7D2557),
    (852, 2, 4, -4, "str_short_to_long", 0x7D254B, 0x7D254B),
    (873, 2, 4, -4, "loc_perp_meta_unwrap", 0x64768A8, 0x437DF7),
    (879, 9, 4, -4, "got_option_unwrap_failed", 0x64DF830, 0x1680C10),
    (906, 2, 4, -4, "loc_impl_sz_overflow", 0x648BA08, 0x446E52),
    (940, 9, 4, -4, "got_foundation_overflow_event", 0x64E4EA8, 0x4524E40),
    (988, 2, 4, -4, "str_result_unwrap", 0x7D3212, 0x7D3212),
    (995, 2, 4, -4, "vtable_try_from_int_err_debug", 0x648C598, 0x648C598),
    (1002, 2, 4, -4, "loc_qtys_try_from", 0x648B9F0, 0x435910),
    (1018, 9, 4, -4, "got_result_unwrap_failed", 0x64DF6A0, 0x1680C30),
    (1025, 2, 4, -4, "loc_perp_meta_sub_ovf", 0x6478258, 0x437DF7),
    (1031, 9, 4, -4, "got_panic_const_sub_overflow", 0x64DF848, 0x1681E40),
]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def format_hex(b: bytes) -> str:
    h = b.hex()
    return "\n".join(h[i:i + 32] for i in range(0, len(h), 32)) + "\n"


def read_body_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8"))


def portable_symbol(sym: str) -> str:
    sym = re.sub(r"\.llvm\.\d+", "", sym)
    sym = re.sub(r"Cs[0-9A-Za-z]+_", "CsHASH_", sym)
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH.", sym)
    sym = re.sub(r"anon\.[0-9a-f]+\.", "anon.HASH.", sym)
    return sym


def resolve_target_binary():
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    return None


def sections_by_name(data: bytes) -> dict:
    raw = sections(data)
    if isinstance(raw, dict):
        return raw
    result = {}
    for sec in raw:
        if sec["name"] in result:
            raise ValueError(f"duplicate section name: {sec['name']}")
        result[sec["name"]] = sec
    return result


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    if rela["size"] % 24:
        raise ValueError("partial .rela.dyn entry")
    rel_map = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8:
            if r_info >> 32:
                raise ValueError("RELATIVE relocation with a symbol")
            if r_offset in rel_map:
                raise ValueError(f"duplicate RELATIVE relocation slot: {hex(r_offset)}")
            rel_map[r_offset] = r_addend
    return rel_map


def find_direct_call_sites(data: bytes, secs: dict, target_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    pos = 0
    end = len(tbytes) - 5
    while True:
        idx = tbytes.find(b"\xe8", pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + 1)[0]
        if tva + idx + 5 + disp == target_va:
            sites.append(tva + idx)
        pos = idx + 1
    return sites


def find_indirect_got_call_sites(data: bytes, secs: dict, got_slot_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    pos = 0
    end = len(tbytes) - 6
    while True:
        idx = tbytes.find(b"\xff\x15", pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + 2)[0]
        if tva + idx + 6 + disp == got_slot_va:
            sites.append(tva + idx)
        pos = idx + 2
    return sites


def extract_cfa_ops(elf_path: Path, pc_needle: str) -> list:
    out = subprocess.check_output(["readelf", "--debug-dump=frames", str(elf_path)], text=True)
    ops = []
    capturing = False
    for line in out.splitlines():
        if pc_needle in line and "FDE" in line:
            capturing = True
            continue
        if capturing:
            s = line.strip()
            if not s:
                break
            if s.startswith("DW_CFA_nop"):
                continue
            s = re.sub(r" to [0-9a-fA-F]+$", "", s)
            ops.append(s)
    return ops


def expected_pow10_bytes() -> bytes:
    cur = 1.0
    vals = []
    for _ in range(256):
        vals.append(cur)
        cur *= 10.0
    return struct.pack("<256d", *vals)


POW10_256_BYTES = expected_pow10_bytes()
POW10_256_SHA256 = sha(POW10_256_BYTES)


def parse_obj(obj_path: Path, needle: str):
    buf = obj_path.read_bytes()
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        return None
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", buf, o)
        shdrs.append({
            "idx": i, "name_off": sh[0], "type": sh[1], "flags": sh[2],
            "addr": sh[3], "offset": sh[4], "size": sh[5],
            "link": sh[6], "info": sh[7], "entsize": sh[9],
        })
    shstr = buf[shdrs[e_shstrndx]["offset"]:shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for sh in shdrs:
        end = shstr.index(b"\x00", sh["name_off"])
        sh["name"] = shstr[sh["name_off"]:end].decode("utf-8", "replace")

    symtab = next((s for s in shdrs if s["type"] == 2), None)
    if symtab is None:
        return None
    strtab = shdrs[symtab["link"]]
    strbytes = buf[strtab["offset"]:strtab["offset"] + strtab["size"]]

    syms = []
    nsyms = symtab["size"] // symtab["entsize"]
    for idx in range(nsyms):
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, so)
        end = strbytes.index(b"\x00", st_name)
        name = strbytes[st_name:end].decode("utf-8", "replace")
        syms.append((name, st_info & 0xF, st_shndx, st_value, st_size))

    for sh in shdrs:
        if sh["name"].startswith(".text.") and needle in sh["name"] and sh["size"] > 100:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            sym_name = sh["name"][len(".text."):]
            rela_sh = next((s for s in shdrs if s["type"] == 4 and s["info"] == sh["idx"]), None)
            rels = []
            if rela_sh is not None:
                nrel = rela_sh["size"] // rela_sh["entsize"]
                for k in range(nrel):
                    ro, rinfo, radd = struct.unpack_from("<QQq", buf, rela_sh["offset"] + k * 24)
                    rtype = rinfo & 0xFFFFFFFF
                    rsym_idx = rinfo >> 32
                    rsym_name, _st, _rshndx, _rval, _rsz = syms[rsym_idx]
                    rels.append({
                        "offset": ro,
                        "kind": rtype,
                        "width": 4,
                        "addend": radd,
                        "symbol": portable_symbol(rsym_name),
                    })
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            cfa_ops = extract_cfa_ops(obj_path, f"..{len(body):016x}")
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "has_lsda": lsda_sh is not None,
                "cfa_ops": cfa_ops,
            }
    return None


def shutil_which(name: str):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def rebuild_harness() -> dict:
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="re001_fill_pnl_") as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
        env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", str(harness / "Cargo.toml"),
            "--bin", BIN_NAME,
        ]
        if shutil_which("cargo") is None:
            raise ValueError("cargo not found in PATH")
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0 and "+1.95.0" in p.stderr:
            cmd = [c for c in cmd if c != "+1.95.0"]
            p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise ValueError(f"Harness build failed:\n{p.stdout}\n{p.stderr}")

        found = []
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.risk-*.rcgu.o.rcgu.o"))):
            hit = parse_obj(Path(obj), FUNC_NEEDLE)
            if hit is not None:
                found.append(hit)
        if not found:
            for obj in sorted(glob.glob(str(Path(td) / "release/deps" / "*.o"))):
                hit = parse_obj(Path(obj), FUNC_NEEDLE)
                if hit is not None:
                    found.append(hit)
        if len(found) != 1:
            raise ValueError(f"Expected 1 compiled match for {FUNC_NEEDLE}, found {len(found)}")
        return found[0]


def verify_reloc_operands(tb: bytes, secs: dict, data: bytes, rela_map: dict, relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    rodata = secs[".rodata"]
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, exp_slot, exp_dst = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")
        disp = struct.unpack_from("<i", tb, exp_off)[0]
        target_va = TARGET_VA + exp_off + 4 + disp
        if target_va != exp_slot:
            raise ValueError(f"Operand VA mismatch for {role}: got {hex(target_va)}, want {hex(exp_slot)}")
        if exp_kind == 9:
            resolved = rela_map.get(target_va)
            if resolved != exp_dst:
                raise ValueError(f"GOT RELA slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif role in EXPECTED_LOC_FILES:
            _slot, exp_str_va, exp_bytes = EXPECTED_LOC_FILES[role]
            resolved = rela_map.get(target_va)
            if resolved != exp_str_va:
                raise ValueError(f"Location RELA slot {hex(target_va)} resolved to {resolved}, want {hex(exp_str_va)}")
            off = rodata["offset"] + (resolved - rodata["address"])
            got = data[off:off + len(exp_bytes)]
            if got != exp_bytes:
                raise ValueError(f"Location string mismatch for {role}: got {got!r}, want {exp_bytes!r}")
        elif role in EXPECTED_RODATA_BYTES:
            _va, exp_bytes = EXPECTED_RODATA_BYTES[role]
            off = rodata["offset"] + (target_va - rodata["address"])
            got = data[off:off + len(exp_bytes)]
            if got != exp_bytes:
                raise ValueError(f".rodata string mismatch for {role}: got {got!r}, want {exp_bytes!r}")
        elif role.startswith("rodata_pow10_"):
            off = rodata["offset"] + (target_va - rodata["address"])
            got = data[off:off + len(POW10_256_BYTES)]
            if got != POW10_256_BYTES:
                raise ValueError(f".rodata POW10[256] mismatch at {role} ({hex(target_va)})")


def verify_core(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list,
                secs: dict, data: bytes, rela_map: dict) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    if has_lsda:
        raise ValueError("Expected NO-LSDA on compiled object")
    if cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError(f"CFA ops mismatch: got {len(cfa_ops)} ops, want {len(EXPECTED_CFA_OPS)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != 919 or res["equal_non_relocation_bytes"] != 919:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, secs, data, rela_map, relocs)
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list,
                 secs: dict, data: bytes, rela_map: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Negative control unexpectedly passed: {label}")

    bad_tb = bytearray(tb)
    bad_tb[0] ^= 1
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, has_lsda, cfa_ops, secs, data, rela_map))

    bad_src = bytearray(src)
    bad_src[0x40] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, has_lsda, cfa_ops, secs, data, rela_map))

    must_fail("truncated_body", lambda: verify_core(tb, src[:-1], relocs, has_lsda, cfa_ops, secs, data, rela_map))

    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, list(relocs[:-1]), has_lsda, cfa_ops, secs, data, rela_map))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_core(tb, src, bad_rel, has_lsda, cfa_ops, secs, data, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64E4EA8] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, data, bad_rela_map))

    bad_loc_map = dict(rela_map)
    bad_loc_map[0x64768A8] = 0x1234
    must_fail("corrupted_location_target", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, data, bad_loc_map))

    must_fail("unexpected_lsda_flag", lambda: verify_core(tb, src, relocs, True, cfa_ops, secs, data, rela_map))

    must_fail("corrupted_cfa_ops", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops[:-1], secs, data, rela_map))

    return rejected


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, _slot, _dst = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_offline_core(src: bytes, relocs: list, has_lsda: bool, cfa_ops: list, cmp_res: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: src={len(src)} want={TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)}")
    if has_lsda:
        raise ValueError("Expected NO-LSDA on compiled object")
    if cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError("CFA ops mismatch")
    verify_reloc_shape(relocs)
    if (not cmp_res.get("relocation_qualified")
            or cmp_res.get("non_relocation_bytes") != 919
            or cmp_res.get("equal_non_relocation_bytes") != 919
            or cmp_res.get("non_relocation_difference_offsets") != []):
        raise ValueError(f"Offline comparison witness mismatch: {cmp_res}")
    return cmp_res


def run_offline_controls(src: bytes, relocs: list, has_lsda: bool, cfa_ops: list, cmp_res: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Offline negative control unexpectedly passed: {label}")

    bad_src = bytearray(src)
    bad_src[0] ^= 1
    must_fail("corrupted_src_byte", lambda: verify_offline_core(bytes(bad_src), relocs, has_lsda, cfa_ops, cmp_res))
    must_fail("truncated_src", lambda: verify_offline_core(src[:-1], relocs, has_lsda, cfa_ops, cmp_res))
    must_fail("missing_relocation_entry", lambda: verify_offline_core(src, list(relocs[:-1]), has_lsda, cfa_ops, cmp_res))
    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_offline_core(src, bad_rel, has_lsda, cfa_ops, cmp_res))
    must_fail("unexpected_lsda_flag", lambda: verify_offline_core(src, relocs, True, cfa_ops, cmp_res))
    must_fail("corrupted_cfa_ops", lambda: verify_offline_core(src, relocs, has_lsda, cfa_ops[:-1], cmp_res))
    bad_cmp = dict(cmp_res)
    bad_cmp["relocation_qualified"] = False
    must_fail("corrupted_cmp_flag", lambda: verify_offline_core(src, relocs, has_lsda, cfa_ops, bad_cmp))
    bad_cmp2 = dict(cmp_res)
    bad_cmp2["non_relocation_difference_offsets"] = [16]
    must_fail("corrupted_cmp_diffs", lambda: verify_offline_core(src, relocs, has_lsda, cfa_ops, bad_cmp2))
    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    node_path = resolve_target_binary()
    if node_path is None:
        if write:
            raise ValueError("Cannot --write without live node #115 binary (set HL_NODE_115_BIN)")
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        if rebuild:
            rebuilt = rebuild_harness()
            src = rebuilt["body"]
            relocs = rebuilt["relocations"]
            has_lsda = rebuilt["has_lsda"]
            cfa_ops = rebuilt["cfa_ops"]
            if read_body_hex(HERE / "body.hex") != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
        else:
            src = read_body_hex(HERE / "body.hex")
            relocs = doc["compiled"]["relocations"]
            has_lsda = doc["compiled"]["has_lsda"]
            cfa_ops = doc["compiled"]["cfa_ops"]
        call_sites = doc["target"]["indirect_got_call_sites"]
        if call_sites != [hex(x) for x in INDIRECT_CALL_SITES]:
            raise ValueError(f"Offline indirect call sites mismatch: {call_sites}")
        res = verify_offline_core(src, relocs, has_lsda, cfa_ops, doc["comparison"])
        rejected = run_offline_controls(src, relocs, has_lsda, cfa_ops, res) if controls else 0
        if not quiet:
            print(
                f"VERIFIED [offline-witness] {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
                f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
                f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/29, "
                f"cfa=exact ({len(cfa_ops)} ops), NO-LSDA, indirect_callers={len(call_sites)}, controls_rejected={rejected}"
            )
        return res, len(call_sites), rejected

    data = node_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary sha256 mismatch: {sha(data)}")
    secs = sections_by_name(data)
    text = secs[".text"]
    file_off = text["offset"] + (TARGET_VA - text["address"])
    if file_off != TARGET_FILE_OFFSET:
        raise ValueError(f"File offset mismatch: {hex(file_off)} != {hex(TARGET_FILE_OFFSET)}")
    tb = data[file_off:file_off + TARGET_SIZE]
    _summary, fdes, *_rest = fde_extents(data)
    fde = fdes[TARGET_FDE_IDX]
    if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
        TARGET_VA, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, None
    ):
        raise ValueError(f"FDE metadata mismatch: {fde}")
    target_cfa_ops = extract_cfa_ops(node_path, f"pc={TARGET_VA:016x}..{TARGET_END:016x}")
    if target_cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError("Target binary CFA ops mismatch")
    rela_map = find_rela_dyn_map(data, secs)
    if rela_map.get(GOT_SLOT_VA) != TARGET_VA:
        raise ValueError(f"Target GOT slot {hex(GOT_SLOT_VA)} mismatch: {rela_map.get(GOT_SLOT_VA)}")
    direct_calls = find_direct_call_sites(data, secs, TARGET_VA)
    if direct_calls != []:
        raise ValueError(f"Unexpected direct call sites: {[hex(x) for x in direct_calls]}")
    call_sites = find_indirect_got_call_sites(data, secs, GOT_SLOT_VA)
    if call_sites != INDIRECT_CALL_SITES:
        raise ValueError(f"Indirect GOT call sites mismatch: {[hex(x) for x in call_sites]}")

    if rebuild or write:
        rebuilt = rebuild_harness()
        src = rebuilt["body"]
        relocs = rebuilt["relocations"]
        has_lsda = rebuilt["has_lsda"]
        cfa_ops = rebuilt["cfa_ops"]
        symbol = rebuilt["symbol"]
        if write:
            (HERE / "body.hex").write_text(format_hex(src), encoding="utf-8")
        else:
            stored = read_body_hex(HERE / "body.hex")
            if stored != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
    else:
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        src = read_body_hex(HERE / "body.hex")
        relocs = doc["compiled"]["relocations"]
        has_lsda = doc["compiled"]["has_lsda"]
        cfa_ops = doc["compiled"]["cfa_ops"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, data, rela_map)

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "component": "risk",
            "target": {
                "path": TARGET_REL,
                "sha256": TARGET_SHA256,
                "va_start": hex(TARGET_VA),
                "va_end": hex(TARGET_END),
                "file_offset": hex(TARGET_FILE_OFFSET),
                "bytes": TARGET_SIZE,
                "body_sha256": TARGET_BODY_SHA256,
                "fde_index": TARGET_FDE_IDX,
                "fde_va": hex(TARGET_FDE_VA),
                "cie_va": hex(TARGET_CIE_VA),
                "lsda": None,
                "cfa_ops": target_cfa_ops,
                "got_slot_va": hex(GOT_SLOT_VA),
                "direct_call_sites": [],
                "indirect_got_call_sites": [hex(x) for x in call_sites],
                "caller": {
                    "va_start": hex(CALLER_VA_START),
                    "va_end": hex(CALLER_VA_END),
                    "fde_index": CALLER_FDE_IDX,
                },
                "pow10_256_sha256": POW10_256_SHA256,
                "direction_strings": {
                    k: {"va": hex(v[0]), "text": v[1].decode("utf-8")}
                    for k, v in EXPECTED_RODATA_BYTES.items()
                    if k.startswith("str_") and k != "str_result_unwrap"
                },
            },
            "compiled": {
                "toolchain": TOOLCHAIN,
                "profile": {
                    "opt_level": 3,
                    "overflow_checks": True,
                    "lto": "thin",
                    "codegen_units": 16,
                },
                "forbid_unsafe_code_all_crates": True,
                "external_crates": 0,
                "non_standard_llvm_args": 0,
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": len(src),
                "body_sha256": sha(src),
                "has_lsda": has_lsda,
                "cfa_ops": cfa_ops,
                "cfa_equal": cfa_ops == target_cfa_ops,
                "relocations": relocs,
            },
            "operands": [
                {
                    "offset": s[0],
                    "kind": s[1],
                    "role": s[4],
                    "slot_or_va": hex(s[5]),
                    "resolved_target": hex(s[6]),
                }
                for s in RELOC_SPECS
            ],
            "comparison": res,
            "relocation_qualified": True,
            "cfa_equal": True,
            "no_lsda": True,
            "registered_in_byte_windows": False,
        }
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, has_lsda, cfa_ops, secs, data, rela_map) if controls else 0

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/29, "
            f"cfa=exact ({len(cfa_ops)} ops), NO-LSDA, indirect_callers={len(call_sites)}, controls_rejected={rejected}"
        )
    return res, len(call_sites), rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    verify(rebuild=args.rebuild, controls=args.controls, write=args.write, quiet=False)


if __name__ == "__main__":
    main()
