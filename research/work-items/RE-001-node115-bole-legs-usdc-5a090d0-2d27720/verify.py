#!/usr/bin/env python3
"""RE-001: node #115 twin FDEs 0x5a090d0..0x5a09428 (856 B, FDE #116391) and
0x2d27720..0x2d27a78 (856 B, FDE #39952) — total +1,712 B first-party NO-LSDA
static binary witness and clean-room rustc 1.95.0 reconstruction of BoLe
per-side leg USDC summation (`SideMap::new(|side| ...)` over `legs[side]`
calling `Reserves::reserve(token)?`, `wei_to_usdc(...)`, `Usdc::add_reported`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result on BOTH twin FDEs: exact 856/856 B extent,
816/816 non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 10/10 relocation operands resolved
against node #115, `.rodata` caller location `l1/src/qtys/mod.rs:833:1` exact,
and `0x48 B` `.eh_frame` FDE/CFA (CIE `zR`, NO-LSDA) exact.
Zero external crates, `#![forbid(unsafe_code)]`, zero non-standard LLVM flags.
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
WORK_ITEM = "RE-001-node115-bole-legs-usdc-5a090d0-2d27720"
BIN_NAME = "bole_bin"
FUNC_NEEDLE = "7bole_l114bole_legs_usdc"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 856
NON_RELOC_BYTES = 816
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

COMPILED_BODY_SHA256 = "634cd7e262520fb11f7a69a568e4dd40e35effa30884380c9922b53628f13d51"
EXPECTED_FDE_CFA_TAIL_HEX = (
    "410e10420e18420e20420e28420e30410e38440ea001"
    "83078c068d058e048f038602033f030e38410e30420e28420e20420e18420e10410e080000"
)
TARGET_LOC_FILE_VA = 0x435910
TARGET_LOC_FILE_HEX = b"l1/src/qtys/mod.rs".hex()
TARGET_LOC_LINE = 833
TARGET_LOC_COL = 1

# Shared relocation shape: (offset, elf_type, width, addend, role)
RELOC_SHAPE = [
    (0xa2, 4, 4, -4, "btree_search_tree_borrow"),
    (0xd6, 4, 4, -4, "vec_deque_binary_search_by_borrow"),
    (0x12b, 9, 4, -4, "got_wei_to_usdc_borrow"),
    (0x161, 2, 4, -4, "loc_add_reported_borrow"),
    (0x16a, 9, 4, -4, "got_quantity_alert_borrow"),
    (0x235, 4, 4, -4, "btree_search_tree_supply"),
    (0x266, 4, 4, -4, "vec_deque_binary_search_by_supply"),
    (0x2c3, 9, 4, -4, "got_wei_to_usdc_supply"),
    (0x2f9, 2, 4, -4, "loc_add_reported_supply"),
    (0x302, 9, 4, -4, "got_quantity_alert_supply"),
]

# Both identical monomorphization twins in node #115
TARGETS = [
    {
        "name": "primary_5a090d0",
        "va_start": 0x5a090d0,
        "va_end": 0x5a09428,
        "file_offset": 0x5a080d0,
        "body_sha256": "31f21a47108d6f188544974541c345ef1b4259a784e42910a0adb9ddbab56bd9",
        "fde_index": 116391,
        "fde_va": 0xfc07a4,
        "cie_va": 0xca6ed8,
        "lsda": None,
        "direct_call_sites": [0x54b4852, 0x54c0ddb],
        "callers": [
            {"call_site": "0x54b4852", "va_start": "0x54a9c70", "va_end": "0x54b66a2", "fde_index": 106753},
            {"call_site": "0x54c0ddb", "va_start": "0x54b66b0", "va_end": "0x54c2ae8", "fde_index": 106754},
        ],
        "reloc_targets": [
            (0x35bf460, 0x35bf460),
            (0x4556410, 0x4556410),
            (0x64e71b8, 0x434f790),
            (0x64b8010, TARGET_LOC_FILE_VA),
            (0x64e4ea8, 0x4524e40),
            (0x35bf460, 0x35bf460),
            (0x4556410, 0x4556410),
            (0x64e71b8, 0x434f790),
            (0x64b8010, TARGET_LOC_FILE_VA),
            (0x64e4ea8, 0x4524e40),
        ],
    },
    {
        "name": "twin_2d27720",
        "va_start": 0x2d27720,
        "va_end": 0x2d27a78,
        "file_offset": 0x2d26720,
        "body_sha256": "2e3e51ea9925edc38ae111c2eed527b463dadf3d01e73342a90fdca9752a2a1c",
        "fde_index": 39952,
        "fde_va": 0xd91d28,
        "cie_va": 0xca6ed8,
        "lsda": None,
        "direct_call_sites": [0x2be9260],
        "callers": [
            {"call_site": "0x2be9260", "va_start": "0x2bdf8f0", "va_end": "0x2beafa1", "fde_index": 37807},
        ],
        "reloc_targets": [
            (0x35bf460, 0x35bf460),
            (0x4556410, 0x4556410),
            (0x64e71b8, 0x434f790),
            (0x64511f8, TARGET_LOC_FILE_VA),
            (0x64e4ea8, 0x4524e40),
            (0x35bf460, 0x35bf460),
            (0x4556410, 0x4556410),
            (0x64e71b8, 0x434f790),
            (0x64511f8, TARGET_LOC_FILE_VA),
            (0x64e4ea8, 0x4524e40),
        ],
    },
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
    sym = re.sub(r"anon\.[0-9a-f]+\.", "anon.HASH.", sym)
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH.", sym)
    return sym


def resolve_target_binary():
    for env_key in ("HL_NODE_115_BIN", "HL_NODE_BIN"):
        override = os.environ.get(env_key)
        if override:
            p = Path(override)
            if p.is_file() and p.stat().st_size > 1024:
                return p
            return None
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    return None


def sections_by_name(data: bytes) -> dict:
    raw = sections(data)
    if isinstance(raw, dict):
        return raw
    return {s["name"]: s for s in raw}


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    rel_map = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8:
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


def va_to_offset(secs: dict, va: int) -> int:
    for s in secs.values():
        if s["address"] <= va < s["address"] + s["size"] and s["offset"] > 0:
            return s["offset"] + (va - s["address"])
    raise ValueError(f"VA {hex(va)} not mapped in ELF sections")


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

    eh_sh = next((s for s in shdrs if s["name"] == ".eh_frame"), None)
    eh_bytes = buf[eh_sh["offset"]:eh_sh["offset"] + eh_sh["size"]] if eh_sh else b""
    fde_len = struct.unpack_from("<I", eh_bytes, 0x18)[0] if len(eh_bytes) >= 0x18 + 0x4c else 0
    fde_cfa_tail_hex = eh_bytes[0x18 + 0x11:0x18 + 0x4c].hex() if fde_len == 0x48 else ""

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
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "has_lsda": lsda_sh is not None,
                "fde_length": fde_len,
                "fde_cfa_tail_hex": fde_cfa_tail_hex,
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
    with tempfile.TemporaryDirectory(prefix="re001_bole_legs_") as td:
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
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.bole_l1.*.rcgu.o.rcgu.o"))):
            hit = parse_obj(Path(obj), FUNC_NEEDLE)
            if hit is not None:
                found.append(hit)
        if len(found) != 1:
            raise ValueError(f"Expected 1 compiled match for {FUNC_NEEDLE}, found {len(found)}")
        return found[0]


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SHAPE):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SHAPE)}")
    for rel, spec in zip(relocs, RELOC_SHAPE):
        exp_off, exp_kind, exp_w, exp_add, role = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_target_relocs(tgt_spec: dict, tb: bytes, secs: dict, data: bytes, rela_map: dict, relocs: list) -> None:
    verify_reloc_shape(relocs)
    va_start = tgt_spec["va_start"]
    rodata = secs[".rodata"]
    for rel, shape, (exp_slot, exp_dst) in zip(relocs, RELOC_SHAPE, tgt_spec["reloc_targets"]):
        exp_off, exp_kind, _w, _add, role = shape
        disp = struct.unpack_from("<i", tb, exp_off)[0]
        target_va = va_start + exp_off + 4 + disp
        if target_va != exp_slot:
            raise ValueError(f"{tgt_spec['name']} operand VA mismatch for {role}: got {hex(target_va)}, want {hex(exp_slot)}")
        if exp_kind == 9:
            resolved = rela_map.get(target_va)
            if resolved != exp_dst:
                raise ValueError(f"{tgt_spec['name']} GOT slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif role.startswith("loc_"):
            loc_ptr = rela_map.get(target_va)
            if loc_ptr != exp_dst:
                raise ValueError(f"{tgt_spec['name']} Location file ptr at {hex(target_va)}: got {loc_ptr}, want {hex(exp_dst)}")
            lfo = va_to_offset(secs, target_va)
            loc_len, loc_line, loc_col = struct.unpack_from("<QII", data, lfo + 8)
            if (loc_len, loc_line, loc_col) != (18, TARGET_LOC_LINE, TARGET_LOC_COL):
                raise ValueError(f"{tgt_spec['name']} Location metadata mismatch: {(loc_len, loc_line, loc_col)}")
            sfo = rodata["offset"] + (loc_ptr - rodata["address"])
            raw = data[sfo:sfo + loc_len].hex()
            if raw != TARGET_LOC_FILE_HEX:
                raise ValueError(f"{tgt_spec['name']} Location path mismatch: got {raw}")


def verify_live_pair(src: bytes, relocs: list, has_lsda: bool, fde_length: int, fde_cfa_tail_hex: str,
                     target_bodies: dict, secs: dict, data: bytes, rela_map: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Compiled length mismatch: {len(src)} != {TARGET_SIZE}")
    if has_lsda:
        raise ValueError("Unexpected LSDA on NO-LSDA target")
    if fde_length != 0x48 or fde_cfa_tail_hex != EXPECTED_FDE_CFA_TAIL_HEX:
        raise ValueError(f"FDE/CFA mismatch: len={hex(fde_length)} tail={fde_cfa_tail_hex}")
    results = {}
    for tgt_spec in TARGETS:
        name = tgt_spec["name"]
        tb = target_bodies[name]
        if len(tb) != TARGET_SIZE:
            raise ValueError(f"{name} length mismatch: {len(tb)} != {TARGET_SIZE}")
        if sha(tb) != tgt_spec["body_sha256"]:
            raise ValueError(f"{name} body sha256 mismatch: {sha(tb)}")
        res = compare(src, tb, relocs)
        if not res["relocation_qualified"]:
            raise ValueError(f"{name} not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
        if res["non_relocation_bytes"] != NON_RELOC_BYTES or res["equal_non_relocation_bytes"] != NON_RELOC_BYTES:
            raise ValueError(f"{name} unexpected non-reloc equality: {res}")
        if res["non_relocation_difference_offsets"] != []:
            raise ValueError(f"{name} non-reloc diffs present: {res['non_relocation_difference_offsets']}")
        verify_target_relocs(tgt_spec, tb, secs, data, rela_map, relocs)
        results[name] = res
    return results


def run_live_controls(src: bytes, relocs: list, has_lsda: bool, fde_length: int, fde_cfa_tail_hex: str,
                      target_bodies: dict, secs: dict, data: bytes, rela_map: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Negative control unexpectedly passed: {label}")

    # 1. Corrupt primary target byte
    tb1 = dict(target_bodies)
    b = bytearray(tb1["primary_5a090d0"]); b[0] ^= 1; tb1["primary_5a090d0"] = bytes(b)
    must_fail("corrupt_primary_target", lambda: verify_live_pair(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, tb1, secs, data, rela_map))

    # 2. Corrupt twin target byte
    tb2 = dict(target_bodies)
    b = bytearray(tb2["twin_2d27720"]); b[0] ^= 1; tb2["twin_2d27720"] = bytes(b)
    must_fail("corrupt_twin_target", lambda: verify_live_pair(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, tb2, secs, data, rela_map))

    # 3. Corrupt Loop 1 jump displacement (+0x1a0: eb 06 -> eb 02)
    s1 = bytearray(src); s1[0x1a0] = 0x02
    must_fail("corrupt_loop1_jmp_0x1a0", lambda: verify_live_pair(bytes(s1), relocs, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 4. Corrupt Loop 2 jump displacement (+0x31d: eb 06 -> eb 02)
    s2 = bytearray(src); s2[0x31d] = 0x02
    must_fail("corrupt_loop2_jmp_0x31d", lambda: verify_live_pair(bytes(s2), relocs, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 5. Truncated compiled body
    must_fail("truncated_body", lambda: verify_live_pair(src[:-1], relocs, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 6. Missing relocation entry
    must_fail("missing_reloc", lambda: verify_live_pair(src, list(relocs[:-1]), has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 7. Shifted relocation offset
    r_shift = [dict(r) for r in relocs]; r_shift[0]["offset"] += 1
    must_fail("shifted_reloc_offset", lambda: verify_live_pair(src, r_shift, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 8. Corrupted GOT target (wei_to_usdc)
    rm1 = dict(rela_map); rm1[0x64e71b8] = 0x1234
    must_fail("corrupt_got_wei_to_usdc", lambda: verify_live_pair(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rm1))

    # 9. Corrupted Location file pointer on twin
    rm2 = dict(rela_map); rm2[0x64511f8] = 0x1234
    must_fail("corrupt_twin_location_ptr", lambda: verify_live_pair(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rm2))

    # 10. Unexpected LSDA present
    must_fail("unexpected_lsda", lambda: verify_live_pair(src, relocs, True, fde_length, fde_cfa_tail_hex, target_bodies, secs, data, rela_map))

    # 11. Corrupted FDE/CFA
    must_fail("corrupt_fde_cfa", lambda: verify_live_pair(src, relocs, has_lsda, 0x40, "00" * 55, target_bodies, secs, data, rela_map))

    return rejected


def verify_offline_core(src: bytes, relocs: list, has_lsda: bool, fde_length: int,
                        fde_cfa_tail_hex: str, cmp_map: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Compiled length mismatch: {len(src)} != {TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)}")
    verify_reloc_shape(relocs)
    if has_lsda:
        raise ValueError("Unexpected LSDA on NO-LSDA target")
    if fde_length != 0x48 or fde_cfa_tail_hex != EXPECTED_FDE_CFA_TAIL_HEX:
        raise ValueError(f"FDE/CFA mismatch: len={hex(fde_length)}")
    for tgt_spec in TARGETS:
        c = cmp_map.get(tgt_spec["name"], {})
        if (not c.get("relocation_qualified")
                or c.get("bytes") != TARGET_SIZE
                or c.get("non_relocation_bytes") != NON_RELOC_BYTES
                or c.get("equal_non_relocation_bytes") != NON_RELOC_BYTES
                or c.get("non_relocation_difference_offsets") != []):
            raise ValueError(f"Offline comparison witness invalid for {tgt_spec['name']}: {c}")
    return cmp_map


def run_offline_controls(src: bytes, relocs: list, has_lsda: bool, fde_length: int,
                         fde_cfa_tail_hex: str, cmp_map: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Offline negative control unexpectedly passed: {label}")

    s1 = bytearray(src); s1[0x1a0] = 0x02
    must_fail("corrupt_loop1_jmp_0x1a0", lambda: verify_offline_core(bytes(s1), relocs, has_lsda, fde_length, fde_cfa_tail_hex, cmp_map))

    s2 = bytearray(src); s2[0x31d] = 0x02
    must_fail("corrupt_loop2_jmp_0x31d", lambda: verify_offline_core(bytes(s2), relocs, has_lsda, fde_length, fde_cfa_tail_hex, cmp_map))

    must_fail("truncated_body", lambda: verify_offline_core(src[:-1], relocs, has_lsda, fde_length, fde_cfa_tail_hex, cmp_map))
    must_fail("missing_reloc", lambda: verify_offline_core(src, list(relocs[:-1]), has_lsda, fde_length, fde_cfa_tail_hex, cmp_map))

    r_shift = [dict(r) for r in relocs]; r_shift[0]["offset"] += 1
    must_fail("shifted_reloc_offset", lambda: verify_offline_core(src, r_shift, has_lsda, fde_length, fde_cfa_tail_hex, cmp_map))

    must_fail("unexpected_lsda", lambda: verify_offline_core(src, relocs, True, fde_length, fde_cfa_tail_hex, cmp_map))
    must_fail("corrupt_fde_cfa", lambda: verify_offline_core(src, relocs, has_lsda, 0x40, "00" * 55, cmp_map))

    bad_cmp = {k: dict(v) for k, v in cmp_map.items()}
    bad_cmp["primary_5a090d0"]["non_relocation_difference_offsets"] = [0x1a0]
    must_fail("corrupt_primary_cmp", lambda: verify_offline_core(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, bad_cmp))

    bad_cmp2 = {k: dict(v) for k, v in cmp_map.items()}
    bad_cmp2["twin_2d27720"]["relocation_qualified"] = False
    must_fail("corrupt_twin_cmp", lambda: verify_offline_core(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, bad_cmp2))

    bad_cmp3 = {k: dict(v) for k, v in cmp_map.items()}
    bad_cmp3["twin_2d27720"]["equal_non_relocation_bytes"] = 815
    must_fail("corrupt_twin_equal_count", lambda: verify_offline_core(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, bad_cmp3))

    return rejected


def verify(rebuild: bool = False, controls: bool = False, write_artifacts: bool = False, quiet: bool = False):
    ev_path = HERE / "evidence.json"
    body_path = HERE / "body.hex"

    if rebuild:
        built = rebuild_harness()
        src = built["body"]
        relocs = built["relocations"]
        sym = built["symbol"]
        has_lsda = built["has_lsda"]
        fde_length = built["fde_length"]
        fde_cfa_tail_hex = built["fde_cfa_tail_hex"]
    else:
        doc = json.loads(ev_path.read_text(encoding="utf-8"))
        src = read_body_hex(body_path)
        relocs = doc["compiled"]["relocations"]
        sym = doc["compiled"]["symbol"]
        has_lsda = doc["compiled"]["has_lsda"]
        fde_length = doc["compiled"]["fde_length"]
        fde_cfa_tail_hex = doc["compiled"]["fde_cfa_tail_hex"]

    target_bin = resolve_target_binary()
    if target_bin is not None:
        data = target_bin.read_bytes()
        if sha(data) != TARGET_SHA256:
            raise ValueError(f"Target binary sha256 mismatch: {sha(data)} != {TARGET_SHA256}")
        secs = sections_by_name(data)
        text = secs[".text"]
        rela_map = find_rela_dyn_map(data, secs)
        _summary, fdes, _rest = fde_extents(data)

        target_bodies = {}
        total_callers = 0
        for tgt_spec in TARGETS:
            foff = text["offset"] + (tgt_spec["va_start"] - text["address"])
            if foff != tgt_spec["file_offset"]:
                raise ValueError(f"File offset mismatch for {tgt_spec['name']}: {hex(foff)}")
            target_bodies[tgt_spec["name"]] = data[foff:foff + TARGET_SIZE]
            fde = fdes[tgt_spec["fde_index"]]
            if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
                tgt_spec["va_start"], tgt_spec["va_end"], tgt_spec["fde_va"], tgt_spec["cie_va"], tgt_spec["lsda"]
            ):
                raise ValueError(f"FDE mismatch for {tgt_spec['name']}: {fde}")
            calls = find_direct_call_sites(data, secs, tgt_spec["va_start"])
            if calls != tgt_spec["direct_call_sites"]:
                raise ValueError(f"Direct call sites mismatch for {tgt_spec['name']}: {[hex(c) for c in calls]}")
            total_callers += len(calls)

        results = verify_live_pair(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex,
                                   target_bodies, secs, data, rela_map)
        rejected = run_live_controls(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex,
                                     target_bodies, secs, data, rela_map) if controls else 0

        if write_artifacts:
            body_path.write_text(format_hex(src), encoding="utf-8")
            evidence = {
                "work_item": WORK_ITEM,
                "component": "l1",
                "target_binary": {
                    "path": TARGET_REL,
                    "sha256": TARGET_SHA256,
                },
                "targets": [
                    {
                        "name": t["name"],
                        "va_start": hex(t["va_start"]),
                        "va_end": hex(t["va_end"]),
                        "file_offset": hex(t["file_offset"]),
                        "bytes": TARGET_SIZE,
                        "body_sha256": t["body_sha256"],
                        "fde_index": t["fde_index"],
                        "fde_va": hex(t["fde_va"]),
                        "cie_va": hex(t["cie_va"]),
                        "lsda": None,
                        "direct_call_sites": [hex(c) for c in t["direct_call_sites"]],
                        "callers": t["callers"],
                        "location_struct_va": hex(t["reloc_targets"][3][0]),
                        "location_file_va": hex(TARGET_LOC_FILE_VA),
                        "location_file": "l1/src/qtys/mod.rs",
                        "location_line": TARGET_LOC_LINE,
                        "location_col": TARGET_LOC_COL,
                    }
                    for t in TARGETS
                ],
                "total_matched_bytes": TARGET_SIZE * len(TARGETS),
                "compiled": {
                    "toolchain": TOOLCHAIN,
                    "profile": {
                        "opt_level": 3,
                        "overflow_checks": True,
                        "lto": "thin",
                        "bole_l1_codegen_units": 1,
                        "bole_base_codegen_units": 256,
                        "bole_map_codegen_units": 256,
                    },
                    "rustflags": "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true",
                    "forbid_unsafe_code_all_crates": True,
                    "external_crates": 0,
                    "symbol": sym,
                    "body_path": "body.hex",
                    "body_encoding": "hex",
                    "bytes": len(src),
                    "body_sha256": sha(src),
                    "has_lsda": has_lsda,
                    "fde_length": fde_length,
                    "fde_cfa_tail_hex": fde_cfa_tail_hex,
                    "relocations": relocs,
                },
                "comparison": results,
                "relocation_qualified": True,
                "both_twins_exact": True,
                "registered_in_byte_windows": False,
                "controls_rejected_live": rejected,
            }
            ev_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

        if not quiet:
            print(
                f"OK [live] {WORK_ITEM}: 2x{TARGET_SIZE}={2*TARGET_SIZE} B, "
                f"non-reloc {NON_RELOC_BYTES}/{NON_RELOC_BYTES} B (100.00%) on BOTH 0x5a090d0 & 0x2d27720, "
                f"relocs=10/10, FDE=0x48/NO-LSDA, callers={total_callers}, controls_rejected={rejected}"
            , flush=True)
        return results, total_callers, rejected
    else:
        doc = json.loads(ev_path.read_text(encoding="utf-8"))
        cmp_map = verify_offline_core(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, doc["comparison"])
        total_callers = sum(len(t["direct_call_sites"]) for t in doc["targets"])
        rejected = run_offline_controls(src, relocs, has_lsda, fde_length, fde_cfa_tail_hex, cmp_map) if controls else 0
        if not quiet:
            print(
                f"OK [offline] {WORK_ITEM}: 2x{TARGET_SIZE}={2*TARGET_SIZE} B, "
                f"non-reloc {NON_RELOC_BYTES}/{NON_RELOC_BYTES} B (100.00%) witness on BOTH 0x5a090d0 & 0x2d27720, "
                f"relocs=10/10, FDE=0x48/NO-LSDA, callers={total_callers}, controls_rejected={rejected}"
            , flush=True)
        return cmp_map, total_callers, rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    verify(rebuild=args.rebuild, controls=args.controls, write_artifacts=args.write, quiet=False)


if __name__ == "__main__":
    main()
