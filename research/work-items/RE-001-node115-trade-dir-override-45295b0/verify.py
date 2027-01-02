#!/usr/bin/env python3
"""RE-001: node #115 FDE 0x45295b0..0x45299cb (1,051 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of
first-party `l1` `TradeDirOverride::to_dir_string(self, default_dir: &str) -> String`.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 1,051/1,051 B extent, 891/891
non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 40/40 relocation operands resolved
against node #115, all 11 `.rodata` string/format payloads + both jump tables
(11-entry outer + 4-entry `OutcomeUserAction`) verified, exact 26-op CFA
unwind program, and NO-LSDA.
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
WORK_ITEM = "RE-001-node115-trade-dir-override-45295b0"
BIN_NAME = "trade_dir_override_45295b0"
FUNC_NEEDLE = "2l1NtB2_16TradeDirOverride13to_dir_string"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x45295B0
TARGET_END = 0x45299CB
TARGET_SIZE = TARGET_END - TARGET_VA  # 1,051 B
TARGET_FILE_OFFSET = 0x45285B0
TARGET_FDE_IDX = 83054
TARGET_FDE_VA = 0xECCD7C
TARGET_CIE_VA = 0xCA6ED8
TARGET_BODY_SHA256 = "cd438140a007425cf0dba8aa68c1897f706bb2fe1a787735e04f653439b21c79"
COMPILED_BODY_SHA256 = "78682ab4fa47c6d04dc5ade3c5f843bea5ecefda5eb53a5ef123add26042a6e8"
GOT_SLOT_VA = 0x64E8BD0
INDIRECT_CALL_SITES = [0x2F146A1, 0x545F4FD, 0x54603D7]
CALLERS = [
    {"call_site": "0x2f146a1", "va_start": "0x2f144c0", "va_end": "0x2f14756", "fde_index": 43498},
    {"call_site": "0x545f4fd", "va_start": "0x545eaf0", "va_end": "0x545fa29", "fde_index": 106449},
    {"call_site": "0x54603d7", "va_start": "0x545fa30", "va_end": "0x5460922", "fde_index": 106450},
]
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_CFA_OPS = [
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 4",
    "DW_CFA_def_cfa_offset: 80",
    "DW_CFA_offset: r3 (rbx) at cfa-40",
    "DW_CFA_offset: r12 (r12) at cfa-32",
    "DW_CFA_offset: r14 (r14) at cfa-24",
    "DW_CFA_offset: r15 (r15) at cfa-16",
    "DW_CFA_advance_loc2: 890",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 8",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 80",
]

EXPECTED_RODATA_BYTES = {
    "str_long": (0x459EDC, b"Long"),
    "str_short": (0x7D3C40, b"Short"),
    "str_auto_deleveraging": (0x7D3C45, b"Auto-Deleveraging"),
    "str_spot_dust_conversion": (0x7D3C56, b"Spot Dust Conversion"),
    "str_backstop_borrow_liquidation": (0x7D3C6A, b"Backstop Borrow Liquidation"),
    "str_backstop_borrow_tail16": (0x7D3C75, b"rrow Liquidation"),
    "str_partial_borrow_liquidation": (0x7D3C85, b"Partial Borrow Liquidation"),
    "str_partial_borrow_tail16": (0x7D3C8F, b"rrow Liquidation"),
    "str_net_child_vaults": (0x455230, b"Net Child Vaults"),
    "fmt_liquidated_cross": (0x44AE37, b"\x11Liquidated Cross \xc0\x00"),
    "fmt_liquidated_isolated": (0x44F7AD, b"\x14Liquidated Isolated \xc0\x00"),
}

EXPECTED_JUMP_TABLE_OUTER = (
    0x7D3728,
    [
        0x45295D2,  # 0: Na -> clone default_dir
        0x4529666,  # 1: LiquidatedCross(Side)
        0x45296AB,  # 2: LiquidatedIsolated(Side)
        0x45295E6,  # 3: Settlement
        0x452973E,  # 4: AutoDeleveraging
        0x4529778,  # 5: NetChildVaultPositions
        0x45295D2,  # 6: FallbackVariant6 -> clone default_dir
        0x4529701,  # 7: SpotDustConversion
        0x45297F2,  # 8: BoleBackstopLiquidation
        0x4529625,  # 9: BolePartialLiquidation
        0x45297AE,  # 10: OutcomeUserAction
    ],
)

EXPECTED_JUMP_TABLE_OUTCOME = (
    0x7D3754,
    [
        0x45297C1,  # 0: SplitOutcome
        0x45298EC,  # 1: MergeOutcome
        0x452987A,  # 2: NegateOutcome
        0x45298A8,  # 3: MergeQuestion
    ],
)

# (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
# resolved_target is an int VA for R_X86_64_RELATIVE / PC32, or a dynamic symbol str for R_X86_64_GLOB_DAT.
RELOC_SPECS = [
    (21, 2, 4, -4, "jump_table_outer", 0x7D3728, 0x7D3728),
    (50, 9, 4, -4, "got_raw_vec_handle_error_overflow", 0x64DF498, 0x141E264),
    (61, 9, 4, -4, "got_alloc_settlement", 0x64DF480, 0x6355830),
    (124, 9, 4, -4, "got_alloc_partial_borrow", 0x64DF480, 0x6355830),
    (140, 2, 4, 6, "str_partial_borrow_tail16", 0x7D3C8F, 0x7D3C8F),
    (151, 2, 4, -4, "str_partial_borrow_liquidation", 0x7D3C85, 0x7D3C85),
    (188, 2, 4, -4, "str_long_cross", 0x459EDC, 0x459EDC),
    (195, 2, 4, -4, "str_short_cross", 0x7D3C40, 0x7D3C40),
    (233, 2, 4, -4, "fn_display_ref_str_cross", 0x46DD7F0, 0x46DD7F0),
    (245, 2, 4, -4, "fmt_liquidated_cross", 0x44AE37, 0x44AE37),
    (257, 2, 4, -4, "str_long_isolated", 0x459EDC, 0x459EDC),
    (264, 2, 4, -4, "str_short_isolated", 0x7D3C40, 0x7D3C40),
    (302, 2, 4, -4, "fn_display_ref_str_isolated", 0x46DD7F0, 0x46DD7F0),
    (314, 2, 4, -4, "fmt_liquidated_isolated", 0x44F7AD, 0x44F7AD),
    (328, 9, 4, -4, "got_alloc_fmt_format_inner", 0x64DF6E8, 0x141E3A0),
    (344, 9, 4, -4, "got_alloc_spot_dust", 0x64DF480, 0x6355830),
    (360, 2, 4, -4, "str_spot_dust_conversion", 0x7D3C56, 0x7D3C56),
    (405, 9, 4, -4, "got_alloc_auto_deleveraging", 0x64DF480, 0x6355830),
    (421, 2, 4, -4, "str_auto_deleveraging", 0x7D3C45, 0x7D3C45),
    (463, 9, 4, -4, "got_alloc_net_child_vaults", 0x64DF480, 0x6355830),
    (479, 2, 4, -4, "str_net_child_vaults", 0x455230, 0x455230),
    (516, 2, 4, 40, "jump_table_outcome", 0x7D3754, 0x7D3754),
    (536, 9, 4, -4, "got_alloc_split_outcome", 0x64DF480, 0x6355830),
    (585, 9, 4, -4, "got_alloc_backstop_borrow", 0x64DF480, 0x6355830),
    (601, 2, 4, 7, "str_backstop_borrow_tail16", 0x7D3C75, 0x7D3C75),
    (612, 2, 4, -4, "str_backstop_borrow_liquidation", 0x7D3C6A, 0x7D3C6A),
    (656, 9, 4, -4, "got_alloc_default_dir", 0x64DF480, 0x6355830),
    (683, 9, 4, -4, "got_memcpy_default_dir", 0x64DF508, "memcpy"),
    (721, 9, 4, -4, "got_alloc_negate_outcome", 0x64DF480, 0x6355830),
    (767, 9, 4, -4, "got_alloc_merge_question", 0x64DF480, 0x6355830),
    (835, 9, 4, -4, "got_alloc_merge_outcome", 0x64DF480, 0x6355830),
    (921, 9, 4, -4, "got_raw_vec_handle_error_10", 0x64DF498, 0x141E264),
    (937, 9, 4, -4, "got_raw_vec_handle_error_26", 0x64DF498, 0x141E264),
    (953, 9, 4, -4, "got_raw_vec_handle_error_20", 0x64DF498, 0x141E264),
    (969, 9, 4, -4, "got_raw_vec_handle_error_17", 0x64DF498, 0x141E264),
    (985, 9, 4, -4, "got_raw_vec_handle_error_16", 0x64DF498, 0x141E264),
    (1001, 9, 4, -4, "got_raw_vec_handle_error_27", 0x64DF498, 0x141E264),
    (1015, 9, 4, -4, "got_raw_vec_handle_error_dyn", 0x64DF498, 0x141E264),
    (1031, 9, 4, -4, "got_raw_vec_handle_error_14", 0x64DF498, 0x141E264),
    (1047, 9, 4, -4, "got_raw_vec_handle_error_13", 0x64DF498, 0x141E264),
]

RODATA_ROLE_MAP = {
    "str_partial_borrow_tail16": "str_partial_borrow_tail16",
    "str_partial_borrow_liquidation": "str_partial_borrow_liquidation",
    "str_long_cross": "str_long",
    "str_short_cross": "str_short",
    "fmt_liquidated_cross": "fmt_liquidated_cross",
    "str_long_isolated": "str_long",
    "str_short_isolated": "str_short",
    "fmt_liquidated_isolated": "fmt_liquidated_isolated",
    "str_spot_dust_conversion": "str_spot_dust_conversion",
    "str_auto_deleveraging": "str_auto_deleveraging",
    "str_net_child_vaults": "str_net_child_vaults",
    "str_backstop_borrow_tail16": "str_backstop_borrow_tail16",
    "str_backstop_borrow_liquidation": "str_backstop_borrow_liquidation",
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
    return {s["name"]: s for s in raw}


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
    rel_map = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        rtype = r_info & 0xFFFFFFFF
        rsym = r_info >> 32
        if rtype in (6, 8) and r_offset in rel_map:
            raise ValueError('duplicate relocation slot')
        if rtype == 8:  # R_X86_64_RELATIVE
            rel_map[r_offset] = r_addend
        elif rtype == 6 and rsym > 0:  # R_X86_64_GLOB_DAT
            st_name = struct.unpack_from("<I", data, dynsym["offset"] + rsym * 24)[0]
            end = dynstr_bytes.index(b"\x00", st_name)
            rel_map[r_offset] = dynstr_bytes[st_name:end].decode("ascii", "replace")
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
    with tempfile.TemporaryDirectory(prefix="re001_trade_dir_override_") as td:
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
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.l1-*.rcgu.o.rcgu.o"))):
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


def verify_jump_table(rodata: dict, data: bytes, base_va: int, expected_targets: list) -> None:
    off = rodata["offset"] + (base_va - rodata["address"])
    got = []
    for i in range(len(expected_targets)):
        rel = struct.unpack_from("<i", data, off + i * 4)[0]
        got.append(base_va + rel)
    if got != expected_targets:
        raise ValueError(f"Jump table mismatch at {hex(base_va)}: got {[hex(x) for x in got]}")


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
                raise ValueError(f"GOT RELA slot {hex(target_va)} resolved to {resolved}, want {exp_dst}")
        elif role == "jump_table_outer":
            verify_jump_table(rodata, data, EXPECTED_JUMP_TABLE_OUTER[0], EXPECTED_JUMP_TABLE_OUTER[1])
        elif role == "jump_table_outcome":
            verify_jump_table(rodata, data, EXPECTED_JUMP_TABLE_OUTCOME[0], EXPECTED_JUMP_TABLE_OUTCOME[1])
        elif role in RODATA_ROLE_MAP:
            _va, exp_bytes = EXPECTED_RODATA_BYTES[RODATA_ROLE_MAP[role]]
            off = rodata["offset"] + (target_va - rodata["address"])
            got = data[off:off + len(exp_bytes)]
            if got != exp_bytes:
                raise ValueError(f".rodata payload mismatch for {role}: got {got!r}, want {exp_bytes!r}")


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
    if res["non_relocation_bytes"] != 891 or res["equal_non_relocation_bytes"] != 891:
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
    bad_src[0x45] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, has_lsda, cfa_ops, secs, data, rela_map))

    must_fail("truncated_body", lambda: verify_core(tb, src[:-1], relocs, has_lsda, cfa_ops, secs, data, rela_map))

    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, list(relocs[:-1]), has_lsda, cfa_ops, secs, data, rela_map))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_core(tb, src, bad_rel, has_lsda, cfa_ops, secs, data, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64DF6E8] = 0x1234
    must_fail("corrupted_got_format_inner_target", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, data, bad_rela_map))

    bad_memcpy_map = dict(rela_map)
    bad_memcpy_map[0x64DF508] = "memmove"
    must_fail("corrupted_got_memcpy_symbol", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, data, bad_memcpy_map))

    bad_rodata = bytearray(data)
    str_off = secs[".rodata"]["offset"] + (0x7D3C45 - secs[".rodata"]["address"])
    bad_rodata[str_off] ^= 1
    must_fail("corrupted_rodata_string", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, secs, bytes(bad_rodata), rela_map))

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
            or cmp_res.get("non_relocation_bytes") != 891
            or cmp_res.get("equal_non_relocation_bytes") != 891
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
                f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/{len(RELOC_SPECS)}, "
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
            "component": "l1",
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
                "callers": CALLERS,
                "rodata_payloads": {
                    k: {"va": hex(v[0]), "len": len(v[1]), "sha256": sha(v[1])}
                    for k, v in EXPECTED_RODATA_BYTES.items()
                },
                "jump_tables": {
                    "outer_11": {
                        "va": hex(EXPECTED_JUMP_TABLE_OUTER[0]),
                        "targets": [hex(x) for x in EXPECTED_JUMP_TABLE_OUTER[1]],
                    },
                    "outcome_4": {
                        "va": hex(EXPECTED_JUMP_TABLE_OUTCOME[0]),
                        "targets": [hex(x) for x in EXPECTED_JUMP_TABLE_OUTCOME[1]],
                    },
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
                    "resolved_target": hex(s[6]) if isinstance(s[6], int) else s[6],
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
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/{len(RELOC_SPECS)}, "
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
