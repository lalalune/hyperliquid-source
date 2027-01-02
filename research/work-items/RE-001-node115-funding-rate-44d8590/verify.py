#!/usr/bin/env python3
"""RE-001: node #115 FDE 0x44d8590..0x44d8a0f (1,151 B, NO-LSDA)
static binary witness and clean-room rustc 1.95.0 reconstruction of
first-party `risk` `FundingTracker::funding_rate(&self, asset: Perp) -> Option<f64>`.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 1,151/1,151 B extent, 1,059/1,059
non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 23/23 relocation operands resolved
against node #115, 11/11 `.rodata` constant and panic format payloads
byte-identical, exact 63/63 B raw CFA unwind program (38 ops, 0x4c B FDE,
`cfa=rsp+128`), and `NO-LSDA` on both target and compiled object.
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
WORK_ITEM = "RE-001-node115-funding-rate-44d8590"
BIN_NAME = "funding_rate_44d8590"
FUNC_NEEDLE = "12funding_rate"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x44D8590
TARGET_END = 0x44D8A0F
TARGET_SIZE = TARGET_END - TARGET_VA  # 1,151 B
TARGET_FILE_OFFSET = 0x44D7590
TARGET_FDE_IDX = 81824
TARGET_FDE_VA = 0xEC2510
TARGET_CIE_VA = 0xCA6ED8
TARGET_FDE_LEN = 0x4C
TARGET_CFA_OPS_COUNT = 38
TARGET_CFA_HEX = (
    "410e10420e18420e20420e28420e30410e38440e800183078c068d058e048f03"
    "86020306040e38410e30420e28420e20420e18420e10410e08410e80010000"
)
TARGET_BODY_SHA256 = "2b651a6916ff261c355bd21d8d570500161e86e95b81c3917f100e75d5ed8133"
TARGET_GOT_SLOT = 0x64E7898
EXPECTED_DIRECT_CALL_SITES = []
EXPECTED_INDIRECT_CALL_SITES = [0x2BDFCDC, 0x54AA05C, 0x54B6A9C]
EXPECTED_NON_RELOC_BYTES = 1059
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

RODATA_NEG_ZERO_HEX = "0000000000000080"
RODATA_INTEREST_RATE_HEX = "2d431cebe2361a3f"
RODATA_SIGN_MASK_HEX = "00000000000000800000000000000080"
RODATA_ONE_HEX = "000000000000f03f"
RODATA_NEG_004_HEX = "7b14ae47e17aa4bf"
RODATA_POS_004_HEX = "7b14ae47e17aa43f"
RODATA_EIGHTH_HEX = "000000000000c03f"
RODATA_CLAMP_FMT_HEX = b"$min > max, or either was NaN. min = \xc0\x08, max = \xc0\x00".hex()

# (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target, rodata_hex_or_none)
RELOC_SPECS = [
    (176, 4, 4, -4, "vecdeque_binary_search_small", 0x45562E0, 0x45562E0, None),
    (293, 2, 4, -4, "rodata_neg_zero_1", 0x459458, 0x459458, RODATA_NEG_ZERO_HEX),
    (318, 2, 4, -4, "rodata_neg_zero_2", 0x459458, 0x459458, RODATA_NEG_ZERO_HEX),
    (440, 2, 4, -4, "rodata_interest_rate_1", 0x459B50, 0x459B50, RODATA_INTEREST_RATE_HEX),
    (502, 4, 4, -4, "hash_one_perp_1", 0x47172C0, 0x47172C0, None),
    (518, 4, 4, -4, "indexmap_get_index_of_1", 0x3ED2810, 0x3ED2810, None),
    (526, 2, 4, -4, "rodata_interest_rate_2", 0x459B50, 0x459B50, RODATA_INTEREST_RATE_HEX),
    (640, 4, 4, -4, "hash_one_perp_2", 0x47172C0, 0x47172C0, None),
    (656, 4, 4, -4, "indexmap_get_index_of_2", 0x3ED2810, 0x3ED2810, None),
    (804, 2, 4, -4, "rodata_sign_mask_cst16", 0x4559C0, 0x4559C0, RODATA_SIGN_MASK_HEX),
    (854, 2, 4, -4, "rodata_one_1", 0x4592B0, 0x4592B0, RODATA_ONE_HEX),
    (916, 4, 4, -4, "hash_one_perp_3", 0x47172C0, 0x47172C0, None),
    (932, 4, 4, -4, "indexmap_get_index_of_3", 0x3ED2810, 0x3ED2810, None),
    (940, 2, 4, -4, "rodata_one_2", 0x4592B0, 0x4592B0, RODATA_ONE_HEX),
    (1007, 2, 4, -4, "rodata_neg_004", 0x459A78, 0x459A78, RODATA_NEG_004_HEX),
    (1019, 2, 4, -4, "rodata_pos_004", 0x4590D0, 0x4590D0, RODATA_POS_004_HEX),
    (1031, 2, 4, -4, "rodata_eighth", 0x459230, 0x459230, RODATA_EIGHTH_HEX),
    (1080, 9, 4, -4, "got_f64_debug_fmt", 0x64E0050, 0x1688450, None),
    (1107, 2, 4, -4, "rodata_clamp_panic_fmt", 0x43B859, 0x43B859, RODATA_CLAMP_FMT_HEX),
    (1114, 2, 4, -4, "loc_f64_clamp", 0x63F8658, 0x43EB7A, None),
    (1125, 9, 4, -4, "got_panic_fmt", 0x64DF6B8, 0x1680E80, None),
    (1132, 2, 4, -4, "loc_indexmap_bounds_check", 0x6493B30, 0x449CA9, None),
    (1147, 9, 4, -4, "got_panic_bounds_check", 0x64DF620, 0x1680CBF, None),
]

EXPECTED_RODATA_MAP = {
    s[4]: s[7] for s in RELOC_SPECS if s[7] is not None
}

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
    sym = re.sub(r"\.LCPI\d+_", ".LCPI_", sym)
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
    return {s["name"]: s for s in raw}


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    if rela["size"] % 24 or rela["offset"] < 0 or rela["offset"] + rela["size"] > len(data):
        raise ValueError("rela.dyn extent")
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


def find_indirect_call_sites(data: bytes, secs: dict, got_slot_va: int) -> list:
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
        pos = idx + 1
    return sites


def extract_target_cfa_hex(data: bytes, secs: dict, fde_va: int) -> str:
    eh = secs[".eh_frame"]
    off = eh["offset"] + (fde_va - eh["address"])
    fde_len = struct.unpack_from("<I", data, off)[0]
    if fde_len != TARGET_FDE_LEN:
        raise ValueError(f"Target FDE length mismatch: {hex(fde_len)} != {hex(TARGET_FDE_LEN)}")
    rec = data[off:off + 4 + fde_len]
    if rec[16] != 0:
        raise ValueError(f"Target FDE unexpected augmentation length (expected NO-LSDA aug=0): {rec[16]}")
    return rec[17:].hex()


def extract_obj_cfa_hex(buf: bytes, shdrs: list, target_sh_idx: int) -> str:
    eh = next((s for s in shdrs if s["name"] == ".eh_frame"), None)
    if eh is None:
        raise ValueError("Missing .eh_frame section in compiled object")
    eh_rela = next((s for s in shdrs if s["type"] == 4 and s["info"] == eh["idx"]), None)
    symtab = next(s for s in shdrs if s["type"] == 2)
    sym_shndx = []
    for i in range(symtab["size"] // symtab["entsize"]):
        _, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", buf, symtab["offset"] + i * symtab["entsize"])
        sym_shndx.append(st_shndx)

    rel_target_by_off = {}
    if eh_rela is not None:
        for k in range(eh_rela["size"] // eh_rela["entsize"]):
            ro, rinfo, _ = struct.unpack_from("<QQq", buf, eh_rela["offset"] + k * 24)
            rel_target_by_off[ro] = sym_shndx[rinfo >> 32]

    eh_buf = buf[eh["offset"]:eh["offset"] + eh["size"]]
    pos = 0
    while pos + 4 <= len(eh_buf):
        fde_len = struct.unpack_from("<I", eh_buf, pos)[0]
        if fde_len == 0:
            break
        rec = eh_buf[pos:pos + 4 + fde_len]
        cie_id = struct.unpack_from("<I", rec, 4)[0]
        if cie_id != 0:
            pc_range = struct.unpack_from("<I", rec, 12)[0]
            if rel_target_by_off.get(pos + 8) == target_sh_idx and pc_range == TARGET_SIZE:
                if fde_len != TARGET_FDE_LEN or rec[16] != 0:
                    raise ValueError(f"Compiled FDE mismatch: len={hex(fde_len)} aug={rec[16]}")
                return rec[17:].hex()
        pos += 4 + fde_len
    raise ValueError("Matching FDE not found in compiled .eh_frame")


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

    spec_by_off = {s[0]: s for s in RELOC_SPECS}

    for sh in shdrs:
        if sh["name"].startswith(".text.") and needle in sh["name"] and sh["size"] > 500:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            sym_name = sh["name"][len(".text."):]
            rela_sh = next((s for s in shdrs if s["type"] == 4 and s["info"] == sh["idx"]), None)
            rels = []
            rodata_payloads = {}
            if rela_sh is not None:
                nrel = rela_sh["size"] // rela_sh["entsize"]
                for k in range(nrel):
                    ro, rinfo, radd = struct.unpack_from("<QQq", buf, rela_sh["offset"] + k * 24)
                    rtype = rinfo & 0xFFFFFFFF
                    rsym_idx = rinfo >> 32
                    rsym_name, _st, rshndx, rval, _rsz = syms[rsym_idx]
                    eff_name = rsym_name if rsym_name else (shdrs[rshndx]["name"] if rshndx < len(shdrs) else "")
                    rels.append({
                        "offset": ro,
                        "kind": rtype,
                        "width": 4,
                        "addend": radd,
                        "symbol": portable_symbol(eff_name),
                    })
                    spec = spec_by_off.get(ro)
                    if spec is not None and spec[7] is not None and rtype == 2 and rshndx < len(shdrs):
                        rsec = shdrs[rshndx]
                        nbytes = len(bytes.fromhex(spec[7]))
                        rodata_payloads[spec[4]] = buf[rsec["offset"] + rval:rsec["offset"] + rval + nbytes].hex()
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            cfa_hex = extract_obj_cfa_hex(buf, shdrs, sh["idx"])
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "rodata_payloads": rodata_payloads,
                "has_lsda": lsda_sh is not None,
                "cfa_hex": cfa_hex,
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
    with tempfile.TemporaryDirectory(prefix="re001_funding_rate_") as td:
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
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.rcgu.o"))):
            if obj.endswith(".rcgu.o.rcgu.o"):
                continue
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
        exp_off, exp_kind, exp_w, exp_add, role, exp_slot, exp_dst, exp_ro_hex = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")
        disp = struct.unpack_from("<i", tb, exp_off)[0]
        target_va = TARGET_VA + exp_off + 4 + disp
        if target_va != exp_slot:
            raise ValueError(f"Operand VA mismatch for {role}: got {hex(target_va)}, want {hex(exp_slot)}")
        if exp_kind == 9 or role.startswith("loc_"):
            resolved = rela_map.get(target_va)
            if resolved != exp_dst:
                raise ValueError(f"RELA slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif exp_ro_hex is not None:
            nbytes = len(bytes.fromhex(exp_ro_hex))
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + nbytes].hex()
            if raw != exp_ro_hex:
                raise ValueError(f".rodata payload mismatch for {role} at {hex(target_va)}: got {raw}")


def verify_rodata_payloads(rodata_payloads: dict) -> None:
    if rodata_payloads != EXPECTED_RODATA_MAP:
        raise ValueError(f"Compiled .rodata payloads mismatch: got {rodata_payloads}")


def verify_core(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_hex: str,
                rodata_payloads: dict, secs: dict, data: bytes, rela_map: dict) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != EXPECTED_NON_RELOC_BYTES or res["equal_non_relocation_bytes"] != EXPECTED_NON_RELOC_BYTES:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, secs, data, rela_map, relocs)
    if has_lsda:
        raise ValueError("Unexpected LSDA present on compiled NO-LSDA function")
    if cfa_hex != TARGET_CFA_HEX:
        raise ValueError(f"CFA unwind mismatch: got {cfa_hex}, want {TARGET_CFA_HEX}")
    verify_rodata_payloads(rodata_payloads)
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_hex: str,
                 rodata_payloads: dict, secs: dict, data: bytes, rela_map: dict) -> int:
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
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map))

    bad_src = bytearray(src)
    bad_src[0x40] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map))

    must_fail("truncated_body", lambda: verify_core(tb, src[:-1], relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map))

    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, list(relocs[:-1]), has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_core(tb, src, bad_rel, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64DF620] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, bad_rela_map))

    must_fail("unexpected_lsda_present", lambda: verify_core(tb, src, relocs, True, cfa_hex, rodata_payloads, secs, data, rela_map))

    must_fail("corrupted_cfa", lambda: verify_core(tb, src, relocs, has_lsda, "00" * 63, rodata_payloads, secs, data, rela_map))

    bad_ro = dict(rodata_payloads)
    bad_ro["rodata_eighth"] = "00" * 8
    must_fail("corrupted_rodata_const", lambda: verify_core(tb, src, relocs, has_lsda, cfa_hex, bad_ro, secs, data, rela_map))

    return rejected


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, _slot, _dst, _ro = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_offline_core(src: bytes, expected_src_sha: str, relocs: list, has_lsda: bool,
                        cfa_hex: str, rodata_payloads: dict, cmp_res: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: src={len(src)} want={TARGET_SIZE}")
    if sha(src) != expected_src_sha:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)} != {expected_src_sha}")
    verify_reloc_shape(relocs)
    if has_lsda:
        raise ValueError("Unexpected LSDA present on compiled NO-LSDA function")
    if cfa_hex != TARGET_CFA_HEX:
        raise ValueError(f"CFA unwind mismatch: got {cfa_hex}, want {TARGET_CFA_HEX}")
    verify_rodata_payloads(rodata_payloads)
    if (not cmp_res.get("relocation_qualified")
            or cmp_res.get("non_relocation_bytes") != EXPECTED_NON_RELOC_BYTES
            or cmp_res.get("equal_non_relocation_bytes") != EXPECTED_NON_RELOC_BYTES
            or cmp_res.get("non_relocation_difference_offsets") != []):
        raise ValueError(f"Offline comparison witness mismatch: {cmp_res}")
    return cmp_res


def run_offline_controls(src: bytes, expected_src_sha: str, relocs: list, has_lsda: bool,
                         cfa_hex: str, rodata_payloads: dict, cmp_res: dict) -> int:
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
    must_fail("corrupted_src_byte", lambda: verify_offline_core(bytes(bad_src), expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, cmp_res))
    must_fail("truncated_src", lambda: verify_offline_core(src[:-1], expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, cmp_res))
    must_fail("missing_relocation_entry", lambda: verify_offline_core(src, expected_src_sha, list(relocs[:-1]), has_lsda, cfa_hex, rodata_payloads, cmp_res))
    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_offline_core(src, expected_src_sha, bad_rel, has_lsda, cfa_hex, rodata_payloads, cmp_res))
    must_fail("unexpected_lsda_present", lambda: verify_offline_core(src, expected_src_sha, relocs, True, cfa_hex, rodata_payloads, cmp_res))
    must_fail("corrupted_cfa", lambda: verify_offline_core(src, expected_src_sha, relocs, has_lsda, "00" * 63, rodata_payloads, cmp_res))
    bad_ro = dict(rodata_payloads)
    bad_ro["rodata_clamp_panic_fmt"] = "00" * 48
    must_fail("corrupted_rodata_fmt", lambda: verify_offline_core(src, expected_src_sha, relocs, has_lsda, cfa_hex, bad_ro, cmp_res))
    bad_cmp = dict(cmp_res)
    bad_cmp["relocation_qualified"] = False
    must_fail("corrupted_cmp_flag", lambda: verify_offline_core(src, expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, bad_cmp))
    bad_cmp2 = dict(cmp_res)
    bad_cmp2["non_relocation_difference_offsets"] = [16]
    must_fail("corrupted_cmp_diffs", lambda: verify_offline_core(src, expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, bad_cmp2))
    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    node_path = resolve_target_binary()
    if node_path is None:
        if write:
            raise ValueError("Cannot --write without live node #115 binary (set HL_NODE_115_BIN)")
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        expected_src_sha = doc["compiled"]["body_sha256"]
        if rebuild:
            rebuilt = rebuild_harness()
            src = rebuilt["body"]
            relocs = rebuilt["relocations"]
            has_lsda = rebuilt["has_lsda"]
            cfa_hex = rebuilt["cfa_hex"]
            rodata_payloads = rebuilt["rodata_payloads"]
            if read_body_hex(HERE / "body.hex") != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
        else:
            src = read_body_hex(HERE / "body.hex")
            relocs = doc["compiled"]["relocations"]
            has_lsda = doc["compiled"]["has_lsda"]
            cfa_hex = doc["compiled"]["cfa_hex"]
            rodata_payloads = doc["compiled"]["rodata_payloads"]
        direct_calls = doc["target"]["direct_call_sites"]
        indirect_calls = doc["target"]["indirect_call_sites"]
        if direct_calls != [hex(x) for x in EXPECTED_DIRECT_CALL_SITES]:
            raise ValueError(f"Offline direct call sites mismatch: {direct_calls}")
        if indirect_calls != [hex(x) for x in EXPECTED_INDIRECT_CALL_SITES]:
            raise ValueError(f"Offline indirect call sites mismatch: {indirect_calls}")
        res = verify_offline_core(src, expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, doc["comparison"])
        rejected = run_offline_controls(src, expected_src_sha, relocs, has_lsda, cfa_hex, rodata_payloads, res) if controls else 0
        if not quiet:
            print(
                f"VERIFIED [offline-witness] {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
                f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
                f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/23, "
                f"cfa=exact ({TARGET_CFA_OPS_COUNT} ops, 63/63 B), NO-LSDA, rodata=11/11, "
                f"indirect_callers={len(indirect_calls)}, controls_rejected={rejected}"
            )
        return res, len(indirect_calls), rejected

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
    target_cfa_hex = extract_target_cfa_hex(data, secs, TARGET_FDE_VA)
    if target_cfa_hex != TARGET_CFA_HEX:
        raise ValueError(f"Target CFA bytes mismatch: {target_cfa_hex}")
    rela_map = find_rela_dyn_map(data, secs)
    if rela_map.get(TARGET_GOT_SLOT) != TARGET_VA:
        raise ValueError(f"Target GOT slot {hex(TARGET_GOT_SLOT)} resolved to {rela_map.get(TARGET_GOT_SLOT)}")
    direct_calls = find_direct_call_sites(data, secs, TARGET_VA)
    if direct_calls != EXPECTED_DIRECT_CALL_SITES:
        raise ValueError(f"Direct call sites mismatch: {[hex(x) for x in direct_calls]}")
    indirect_calls = find_indirect_call_sites(data, secs, TARGET_GOT_SLOT)
    if indirect_calls != EXPECTED_INDIRECT_CALL_SITES:
        raise ValueError(f"Indirect call sites mismatch: {[hex(x) for x in indirect_calls]}")

    if rebuild or write:
        rebuilt = rebuild_harness()
        src = rebuilt["body"]
        relocs = rebuilt["relocations"]
        has_lsda = rebuilt["has_lsda"]
        cfa_hex = rebuilt["cfa_hex"]
        rodata_payloads = rebuilt["rodata_payloads"]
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
        cfa_hex = doc["compiled"]["cfa_hex"]
        rodata_payloads = doc["compiled"]["rodata_payloads"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map)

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
                "fde_length": hex(TARGET_FDE_LEN),
                "lsda": None,
                "cfa_ops_count": TARGET_CFA_OPS_COUNT,
                "cfa_hex": TARGET_CFA_HEX,
                "got_slot": hex(TARGET_GOT_SLOT),
                "direct_call_sites": [hex(x) for x in direct_calls],
                "indirect_call_sites": [hex(x) for x in indirect_calls],
                "callers": [
                    {"va_start": "0x2bdf8f0", "va_end": "0x2beafa1", "fde_index": 37807, "call_site": "0x2bdfcdc"},
                    {"va_start": "0x54a9c70", "va_end": "0x54b66a2", "fde_index": 106753, "call_site": "0x54aa05c"},
                    {"va_start": "0x54b66b0", "va_end": "0x54c2ae8", "fde_index": 106754, "call_site": "0x54b6a9c"},
                ],
                "stand_in_callees": [
                    {"role": "vecdeque_binary_search_small", "va_start": "0x45562e0", "va_end": "0x4556401", "fde_index": 83542},
                    {"role": "hash_one_perp", "va_start": "0x47172c0", "va_end": "0x4717433", "fde_index": 88340},
                    {"role": "indexmap_get_index_of", "va_start": "0x3ed2810", "va_end": "0x3ed2904", "fde_index": 71088},
                ],
            },
            "compiled": {
                "toolchain": TOOLCHAIN,
                "profile": {
                    "opt_level": 3,
                    "overflow_checks": True,
                    "lto": "thin",
                    "codegen_units": 16,
                },
                "llvm_args": [],
                "forbid_unsafe_code": True,
                "external_crates": 0,
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": len(src),
                "body_sha256": sha(src),
                "has_lsda": has_lsda,
                "cfa_hex": cfa_hex,
                "cfa_equal": cfa_hex == TARGET_CFA_HEX,
                "rodata_payloads": rodata_payloads,
                "rodata_equal": rodata_payloads == EXPECTED_RODATA_MAP,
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
            "rodata_equal": True,
            "registered_in_byte_windows": False,
        }
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, has_lsda, cfa_hex, rodata_payloads, secs, data, rela_map) if controls else 0

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/23, "
            f"cfa=exact ({TARGET_CFA_OPS_COUNT} ops, 63/63 B), NO-LSDA, rodata=11/11, "
            f"indirect_callers={len(indirect_calls)}, controls_rejected={rejected}"
        )
    return res, len(indirect_calls), rejected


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
