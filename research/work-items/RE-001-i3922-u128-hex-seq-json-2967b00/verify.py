#!/usr/bin/env python3
"""RE-001 (#3922): node #115 FDE 0x2967b00..0x2967d02 (514 B) static binary
witness and clean-room rustc 1.95.0 reconstruction of the compact JSON array
serializer for a `[u128]` slice of 0x-prefixed hexadecimal quantities.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 514/514 B extent, 418/418 non-relocation
bytes equal (`relocation_qualified = True`) across all twenty-four 4-byte
RIP-relative relocation slots. Does not edit research/byte-windows.json or any
pinned repository file.
"""
import argparse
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
WORK_ITEM = "RE-001-i3922-u128-hex-seq-json-2967b00"
CRATE = "u128_hex_seq_json_2967b00"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x2967B00
TARGET_END = 0x2967D02
TARGET_SIZE = TARGET_END - TARGET_VA  # 514 B
TARGET_FDE_IDX = 33711
TARGET_FDE_VA = 0xD728E8
TARGET_CIE_VA = 0xCA6ED8
NON_RELOC_BYTES = 418

TAIL_CALL_SITES = [0x25B8489]
CALLER_FDE = (23364, 0x25B8400, 0x25B84B9, "node115-i3922-server-macro-25b8400")

STR_OPEN_VA = 0x601709
STR_COMMA_VA = 0x60170B
STR_CLOSE_VA = 0x60170C
STR_UNWRAP_VA = 0x6020C3
FMT_TEMPLATE_VA = 0x6021E2
WRITER_VTABLE_VA = 0x644A7E0
FMT_ERROR_VTABLE_VA = 0x6443EB8
PANIC_LOCATION_VA = 0x6444200
CORE_FMT_WRITE_GOT_VA = 0x64DF6F0
ERROR_IO_GOT_VA = 0x64E13C8
UNWRAP_FAILED_GOT_VA = 0x64DF6A0
PANIC_FILE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/support/serde.rs"
PANIC_LINE_COL = (48, 10)
FMT_TEMPLATE = b"\xc1\x20\x00\x80\x60\x00"

# label, start, end, FDE index, registered window id
CALLEE_SPECS = [
    ("write_all", 0x22F2F70, 0x22F30C8, 17340, "node115-rust-vendor-w5-rust-std-22f2f70"),
    ("write_escaped_string", 0x25BF160, 0x25BF287, 23410, "node115-w4-thinlto-vendored-crates-25bf160"),
    ("uint128_lower_hex", 0x29FCF00, 0x29FCFA4, 34895, "node115-w4-thinlto-vendored-crates-29fcf00"),
    ("boxed_io_error", 0x5C54780, 0x5C547F8, 121393, "node115-thinlto-5c54780"),
    ("core_fmt_write", 0x1680500, 0x16806C0, 5381, "node115-std-1680500"),
    ("unwrap_failed", 0x1680C30, 0x1680C82, 5388, "node115-std-1680c30"),
    ("stack_string_write_str", 0x2B414C0, 0x2B41526, 36908, "node115-ruint-writer-2b414c0"),
]

GOT_ENTRIES = {
    CORE_FMT_WRITE_GOT_VA: 0x1680500,
    ERROR_IO_GOT_VA: 0x5C54780,
    UNWRAP_FAILED_GOT_VA: 0x1680C30,
}
WRITER_VTABLE_METHODS = [0x2B414C0, 0x2B40F40, 0x2A916C0]
FMT_ERROR_DEBUG_VA = 0x294A510

# insn offset, field offset, kind, kind name, resolved VA, role
EXPECTED_WITNESS_SLOTS = [
    (0x01A, 0x01D, 2, "R_X86_64_PC32", STR_OPEN_VA, ".rodata 0x601709 (\"[\", len 1)"),
    (0x029, 0x02A, 4, "R_X86_64_PLT32", 0x22F2F70, "direct call 0x22f2f70 (write_all, opening bracket)"),
    (0x05F, 0x062, 2, "R_X86_64_PC32", 0x29FCF00, ".text 0x29fcf00 (<Uint<128, 2> as LowerHex>::fmt pointer, first element)"),
    (0x06B, 0x06E, 2, "R_X86_64_PC32", WRITER_VTABLE_VA, ".data.rel.ro 0x644a7e0 (stack-string fmt::Write vtable, size 0x88, align 8, first element)"),
    (0x072, 0x075, 2, "R_X86_64_PC32", FMT_TEMPLATE_VA, ".rodata 0x6021e2 (format_args! template {:#x}, first element)"),
    (0x083, 0x085, 9, "R_X86_64_GOTPCREL", CORE_FMT_WRITE_GOT_VA, "GOT 0x64df6f0 -> 0x1680500 (core::fmt::write, first element)"),
    (0x0A5, 0x0A6, 4, "R_X86_64_PLT32", 0x25BF160, "direct call 0x25bf160 (escaped-string writer, first element)"),
    (0x0CC, 0x0CF, 9, "R_X86_64_GOTPCREL", CORE_FMT_WRITE_GOT_VA, "GOT 0x64df6f0 -> 0x1680500 (core::fmt::write, hoisted for the loop)"),
    (0x0F2, 0x0F5, 2, "R_X86_64_PC32", STR_COMMA_VA, ".rodata 0x60170b (\",\", len 1)"),
    (0x0F9, 0x0FA, 4, "R_X86_64_PLT32", 0x22F2F70, "direct call 0x22f2f70 (write_all, comma)"),
    (0x11D, 0x120, 2, "R_X86_64_PC32", 0x29FCF00, ".text 0x29fcf00 (<Uint<128, 2> as LowerHex>::fmt pointer, loop)"),
    (0x12C, 0x12F, 2, "R_X86_64_PC32", WRITER_VTABLE_VA, ".data.rel.ro 0x644a7e0 (stack-string fmt::Write vtable, loop)"),
    (0x133, 0x136, 2, "R_X86_64_PC32", FMT_TEMPLATE_VA, ".rodata 0x6021e2 (format_args! template {:#x}, loop)"),
    (0x15B, 0x15C, 4, "R_X86_64_PLT32", 0x25BF160, "direct call 0x25bf160 (escaped-string writer, loop)"),
    (0x172, 0x175, 2, "R_X86_64_PC32", STR_CLOSE_VA, ".rodata 0x60170c (\"]\", len 1, non-empty)"),
    (0x181, 0x182, 4, "R_X86_64_PLT32", 0x22F2F70, "direct call 0x22f2f70 (write_all, closing bracket, non-empty)"),
    (0x18E, 0x190, 9, "R_X86_64_GOTPCREL", ERROR_IO_GOT_VA, "GOT 0x64e13c8 -> 0x5c54780 (boxed error constructor, call)"),
    (0x196, 0x199, 2, "R_X86_64_PC32", STR_CLOSE_VA, ".rodata 0x60170c (\"]\", len 1, empty)"),
    (0x1A5, 0x1A6, 4, "R_X86_64_PLT32", 0x22F2F70, "direct call 0x22f2f70 (write_all, closing bracket, empty)"),
    (0x1D7, 0x1D9, 9, "R_X86_64_GOTPCREL", ERROR_IO_GOT_VA, "GOT 0x64e13c8 -> 0x5c54780 (boxed error constructor, tail jump)"),
    (0x1DD, 0x1E0, 2, "R_X86_64_PC32", STR_UNWRAP_VA, ".rodata 0x6020c3 (unwrap-on-Err message, len 43)"),
    (0x1E4, 0x1E7, 2, "R_X86_64_PC32", FMT_ERROR_VTABLE_VA, ".data.rel.ro 0x6443eb8 (fmt::Error Debug vtable, size 0, align 1)"),
    (0x1EB, 0x1EE, 2, "R_X86_64_PC32", PANIC_LOCATION_VA, ".data.rel.ro 0x6444200 (panic Location, ruint support/serde.rs:48:10)"),
    (0x1FC, 0x1FE, 9, "R_X86_64_GOTPCREL", UNWRAP_FAILED_GOT_VA, "GOT 0x64df6a0 -> 0x1680c30 (core::result::unwrap_failed)"),
]

TARGET_SEGMENTS = [
    (0, 29, '554157415641554154534881ecb80000004889d34989f64989ff488d35', 'segment_0'),
    (33, 42, 'ba010000004889dfe8', 'segment_1'),
    (46, 98, '4885c00f858c0100004d85f60f8456010000410f28070f1144242048c78424b000000000000000488d4424204889442410488d05', 'segment_2'),
    (102, 110, '4889442418488d35', 'segment_3'),
    (114, 117, '488d15', 'segment_4'),
    (121, 133, '488d7c2430488d4c2410ff15', 'segment_5'),
    (137, 166, '84c00f854c010000488d7308488b8c24b0000000488d5424304889dfe8', 'segment_6'),
    (170, 207, '4885c00f85d80000004983fe010f84b500000049c1e60441bc100000004c8d6c2430488b2d', 'segment_7'),
    (211, 245, '666666662e0f1f840000000000430f2804270f11442420ba010000004889df488d35', 'segment_8'),
    (249, 250, 'e8', 'segment_9'),
    (254, 288, '4885c00f858400000048c78424b000000000000000488d4424204889442410488d05', 'segment_10'),
    (292, 303, '48894424184c89ef488d35', 'segment_11'),
    (307, 310, '488d15', 'segment_12'),
    (314, 348, '488d4c2410ffd584c00f8594000000488b8c24b00000004889df488d73084c89eae8', 'segment_13'),
    (352, 373, '4885c075264983c4104d39e60f856effffff488d35', 'segment_14'),
    (377, 386, 'ba010000004889dfe8', 'segment_15'),
    (390, 400, '4885c074244889c7ff15', 'segment_16'),
    (404, 409, 'eb1b488d35', 'segment_17'),
    (413, 422, 'ba010000004889dfe8', 'segment_18'),
    (426, 473, '4885c0751431c04881c4b80000005b415c415d415e415f5dc34889c74881c4b80000005b415c415d415e415f5dff25', 'segment_19'),
    (477, 480, '488d3d', 'segment_20'),
    (484, 487, '488d0d', 'segment_21'),
    (491, 494, '4c8d05', 'segment_22'),
    (498, 510, '488d54240fbe2b000000ff15', 'segment_23'),
    (514, 514, '', 'segment_24'),
]

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
BUILD_COMMAND = [
    "cargo", "+1.95.0", "rustc", "--bin", CRATE,
    "--release", "--offline", "--locked", "--", "-Csave-temps",
]

RELOC_WIDTH_BY_KIND = {
    1: 8,   # R_X86_64_64
    2: 4,   # R_X86_64_PC32
    4: 4,   # R_X86_64_PLT32
    9: 4,   # R_X86_64_GOTPCREL
    10: 4,  # R_X86_64_32
    11: 4,  # R_X86_64_32S
    41: 4,  # R_X86_64_GOTPCRELX
    42: 4,  # R_X86_64_REX_GOTPCRELX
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
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH_REDACTED.", sym)
    sym = re.sub(r"\banon\.[0-9a-f]+\.", "anon.HASH_REDACTED.", sym)
    return re.sub(r"17h[0-9a-f]{16}E$", "17hHASH_REDACTED_E", sym)


def resolve_target_binary() -> Path:
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    raise ValueError(
        f"Target binary {default} is missing or an unpulled LFS pointer; "
        "pull Git LFS or set HL_NODE_115_BIN"
    )


def find_rel32_sites(data: bytes, secs: dict, target_va: int, opcode: bytes) -> list:
    if not opcode:
        raise ValueError("empty opcode")
    text = secs[".text"]
    if not (0 <= text["offset"] and 0 <= text["size"] and text["offset"] + text["size"] <= len(data)):
        raise ValueError(".text section outside the binary")
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    oplen = len(opcode)
    sites = []
    pos = 0
    end = len(tbytes) - oplen - 4
    while True:
        idx = tbytes.find(opcode, pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + oplen)[0]
        if tva + idx + oplen + 4 + disp == target_va:
            sites.append(tva + idx)
        pos = idx + 1
    return sites


def find_rela_dyn_refs(data: bytes, secs: dict, target_va: int) -> list:
    rela = secs[".rela.dyn"]
    if rela["size"] % 24 or not (0 <= rela["offset"] and 0 <= rela["size"] and rela["offset"] + rela["size"] <= len(data)):
        raise ValueError(".rela.dyn is not a whole number of entries inside the binary")
    slots = []
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend == target_va:
            slots.append(r_offset)
    return slots


def check_data_and_got_witnesses(data: bytes, secs: dict) -> dict:
    rela = {}
    sec = secs[".rela.dyn"]
    for o in range(sec["offset"], sec["offset"] + sec["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        rela[r_offset] = (r_info & 0xFFFFFFFF, r_addend)

    def expect_relative(va: int, want: int, what: str) -> None:
        if rela.get(va) != (8, want):
            raise ValueError(f"Unexpected {what} at 0x{va:x}: {rela.get(va)}, expected 0x{want:x}")

    def read(section: str, va: int, n: int) -> bytes:
        s = secs[section]
        if not s["address"] <= va <= va + n <= s["address"] + s["size"]:
            raise ValueError(f"0x{va:x} is outside {section}")
        o = s["offset"] + (va - s["address"])
        return data[o:o + n]

    for got, want in GOT_ENTRIES.items():
        expect_relative(got, want, "GOT entry")
    for i, want in enumerate(WRITER_VTABLE_METHODS):
        expect_relative(WRITER_VTABLE_VA + 24 + 8 * i, want, "fmt::Write vtable method")
    expect_relative(FMT_ERROR_VTABLE_VA + 24, FMT_ERROR_DEBUG_VA, "fmt::Error Debug method")

    w_layout = struct.unpack("<QQQ", read(".data.rel.ro", WRITER_VTABLE_VA, 24))
    if w_layout != (0, 0x88, 8):
        raise ValueError(f"Unexpected stack-string vtable header: {w_layout}")
    e_layout = struct.unpack("<QQQ", read(".data.rel.ro", FMT_ERROR_VTABLE_VA, 24))
    if e_layout != (0, 0, 1):
        raise ValueError(f"Unexpected fmt::Error vtable header: {e_layout}")

    for va, want in [
        (STR_OPEN_VA, b"["),
        (STR_COMMA_VA, b","),
        (STR_CLOSE_VA, b"]"),
        (STR_UNWRAP_VA, b"called `Result::unwrap()` on an `Err` value"),
        (FMT_TEMPLATE_VA, FMT_TEMPLATE),
    ]:
        got = read(".rodata", va, len(want))
        if got != want:
            raise ValueError(f"Unexpected .rodata bytes at 0x{va:x}: {got!r} != {want!r}")

    if PANIC_LOCATION_VA not in rela or rela[PANIC_LOCATION_VA][0] != 8:
        raise ValueError("Missing panic Location file pointer")
    file_va = rela[PANIC_LOCATION_VA][1]
    file_len, line, col = struct.unpack("<QII", read(".data.rel.ro", PANIC_LOCATION_VA + 8, 16))
    file_name = read(".rodata", file_va, file_len)
    if file_name != PANIC_FILE or (line, col) != PANIC_LINE_COL:
        raise ValueError(f"Unexpected panic Location: {file_name!r}:{line}:{col}")

    return {
        "writer_vtable_va": f"0x{WRITER_VTABLE_VA:x}",
        "writer_vtable_size": w_layout[1],
        "writer_vtable_align": w_layout[2],
        "writer_vtable_methods": [f"0x{x:x}" for x in WRITER_VTABLE_METHODS],
        "fmt_error_vtable_va": f"0x{FMT_ERROR_VTABLE_VA:x}",
        "panic_location_va": f"0x{PANIC_LOCATION_VA:x}",
        "panic_location": f"{file_name.decode()}:{line}:{col}",
        "format_template_va": f"0x{FMT_TEMPLATE_VA:x}",
        "format_template_hex": FMT_TEMPLATE.hex(),
        "got_entries": {f"0x{k:x}": f"0x{v:x}" for k, v in GOT_ENTRIES.items()},
    }


def check_provenance(data: bytes, secs: dict) -> dict:
    direct = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct or tail != TAIL_CALL_SITES or rela_refs:
        raise ValueError(f"Unexpected provenance: e8={direct}, e9={tail}, rela={rela_refs}")

    _, fdes, _ = fde_extents(data)
    by_start = {}
    for i, f in enumerate(fdes):
        if f["start"] in by_start:
            raise ValueError(f"duplicate FDE start 0x{f['start']:x}")
        by_start[f["start"]] = (i, f)
    idx, fde = by_start.get(TARGET_VA, (None, {}))
    got = (idx, fde.get("end"), fde.get("fde"), fde.get("cie"), fde.get("lsda"))
    if got != (TARGET_FDE_IDX, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, None):
        raise ValueError(f"Unexpected target FDE: {got}")

    def fde_record(label: str, start: int, end: int, want_idx: int, reg_id: str) -> dict:
        i, f = by_start.get(start, (None, {}))
        if (i, f.get("end")) != (want_idx, end):
            raise ValueError(f"Unexpected FDE for {label} 0x{start:x}: index={i}, end={f.get('end')}")
        return {
            "va_start": f"0x{start:x}",
            "va_end": f"0x{end:x}",
            "bytes": end - start,
            "fde_index": want_idx,
            "registered_window_id": reg_id,
        }

    cidx, cstart, cend, creg = CALLER_FDE
    if not all(cstart <= site < cend for site in tail):
        raise ValueError("Tail-call site is outside the recorded caller")
    return {
        "direct_call_count": len(direct),
        "tail_call_count": len(tail),
        "tail_call_sites": [f"0x{x:x}" for x in tail],
        "rela_dyn_ref_count": len(rela_refs),
        "caller": fde_record("caller", cstart, cend, cidx, creg),
        "callees": {
            label: fde_record(label, start, end, i, reg) for label, start, end, i, reg in CALLEE_SPECS
        },
    }


def parse_obj_func(obj_path: Path, name_needle: str):
    buf = obj_path.read_bytes()
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        return []
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", buf, o)
        shdrs.append({
            "name_off": sh[0], "type": sh[1], "flags": sh[2],
            "addr": sh[3], "offset": sh[4], "size": sh[5],
            "link": sh[6], "info": sh[7], "entsize": sh[9],
        })
    shstr = buf[shdrs[e_shstrndx]["offset"]:shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for sh in shdrs:
        end = shstr.index(b"\x00", sh["name_off"])
        sh["name"] = shstr[sh["name_off"]:end].decode("utf-8", "replace")

    symtab = next((s for s in shdrs if s["type"] == 2), None)
    if symtab is None:
        return []
    strtab = shdrs[symtab["link"]]
    strbytes = buf[strtab["offset"]:strtab["offset"] + strtab["size"]]

    def sym_name(idx: int) -> str:
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx = struct.unpack_from("<IBBH", buf, so)
        if st_name == 0 and (st_info & 0xF) == 3 and st_shndx < len(shdrs):
            return shdrs[st_shndx]["name"]
        end = strbytes.index(b"\x00", st_name)
        return strbytes[st_name:end].decode("utf-8", "replace")

    matches = []
    nsyms = symtab["size"] // symtab["entsize"]
    for idx in range(nsyms):
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, so)
        if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= len(shdrs):
            continue
        end = strbytes.index(b"\x00", st_name)
        name = strbytes[st_name:end].decode("utf-8", "replace")
        if name_needle not in name:
            continue
        sec = shdrs[st_shndx]
        body = buf[sec["offset"] + st_value:sec["offset"] + st_value + st_size]
        lsda = any(s["name"] == f".gcc_except_table.{name}" and s["size"] > 0 for s in shdrs)
        relocs = []
        for rsec in shdrs:
            if rsec["type"] == 4 and rsec["info"] == st_shndx:
                for ro in range(rsec["offset"], rsec["offset"] + rsec["size"], rsec["entsize"]):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, ro)
                    if st_value <= r_offset < st_value + st_size:
                        kind = r_info & 0xFFFFFFFF
                        if kind not in RELOC_WIDTH_BY_KIND:
                            raise ValueError(f"Unsupported x86-64 relocation kind {kind}")
                        relocs.append({
                            "offset": r_offset - st_value,
                            "kind": kind,
                            "width": RELOC_WIDTH_BY_KIND[kind],
                            "addend": r_addend,
                            "symbol": portable_symbol(sym_name(r_info >> 32)),
                        })
        relocs.sort(key=lambda r: r["offset"])
        matches.append({
            "symbol": portable_symbol(name),
            "section": sec["name"],
            "body": body,
            "has_lsda": lsda,
            "relocations": relocs,
        })
    return matches


def rebuild_object() -> dict:
    with tempfile.TemporaryDirectory() as td:
        env = {**os.environ, "CARGO_TARGET_DIR": td}
        env.pop("RUSTFLAGS", None)
        env.pop("RUSTC_BOOTSTRAP", None)
        proc = subprocess.run(
            BUILD_COMMAND, cwd=HERE / "harness", env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        if proc.returncode:
            raise ValueError(f"Offline rebuild failed:\n{proc.stderr[-2000:]}")
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob(f"{CRATE}-*.rcgu.o")):
            if ".no-opt." not in obj.name:
                hits.extend(parse_obj_func(obj, "serialize_u128_quantities"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled target symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected no LSDA on the reconstructed function")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    for lo, hi, want_hex, label in TARGET_SEGMENTS:
        if tb[lo:hi] != bytes.fromhex(want_hex):
            raise ValueError(f"Byte mismatch in {label} at +0x{lo:x}..+0x{hi:x}")
    for insn_off, rel_off, _kind, _kname, want_va, role in EXPECTED_WITNESS_SLOTS:
        disp = struct.unpack_from("<i", tb, rel_off)[0]
        got_va = TARGET_VA + rel_off + 4 + disp
        if got_va != want_va:
            raise ValueError(
                f"Witness disp at +0x{rel_off:x} (insn +0x{insn_off:x}, {role}) "
                f"resolved to 0x{got_va:x}, expected 0x{want_va:x}"
            )


def load_target() -> tuple:
    data = resolve_target_binary().read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    offset = text["offset"] + (TARGET_VA - text["address"])
    return data, secs, offset, data[offset:offset + TARGET_SIZE]


def check_relocations(relocs: list) -> None:
    got = [(r["offset"], r["kind"], r["width"], r["addend"]) for r in relocs]
    want = [(rel, kind, 4, -4) for _insn, rel, kind, _name, _va, _role in EXPECTED_WITNESS_SLOTS]
    if got != want:
        raise ValueError(f"Compiled relocations differ from the expected slots: {got}")


def check_comparison(res: dict) -> None:
    if (
        not res["relocation_qualified"]
        or res["non_relocation_bytes"] != NON_RELOC_BYTES
        or res["equal_non_relocation_bytes"] != NON_RELOC_BYTES
    ):
        raise ValueError(
            f"relocation_qualified={res['relocation_qualified']} "
            f"(equal_non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']})"
        )


def generate() -> None:
    data, secs, offset, tb = load_target()
    check_target_witnesses(tb)
    data_wit = check_data_and_got_witnesses(data, secs)
    provenance = check_provenance(data, secs)
    callees = provenance.pop("callees")

    built = rebuild_object()
    sb, relocs = built["body"], built["relocations"]
    check_relocations(relocs)
    res = compare(sb, tb, relocs)
    check_comparison(res)
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    doc = {
        "work_item": WORK_ITEM,
        "issue": "#3922",
        "related_issues": ["#11362", "#3921"],
        "component": "evm-rpc",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{offset:x}",
            "bytes": TARGET_SIZE,
            "body_sha256": sha(tb),
            "fde_index": TARGET_FDE_IDX,
            "fde_va": f"0x{TARGET_FDE_VA:x}",
            "cie_va": f"0x{TARGET_CIE_VA:x}",
            "lsda": None,
            **provenance,
        },
        "data_witnesses": data_wit,
        "callee_witnesses": callees,
        "external_witnesses": [
            {
                "offset": rel_off,
                "insn_offset": insn_off,
                "kind": kind,
                "kind_name": kind_name,
                "width": 4,
                "addend": -4,
                "target_va": f"0x{va:x}",
                "role": role,
            }
            for insn_off, rel_off, kind, kind_name, va, role in EXPECTED_WITNESS_SLOTS
        ],
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": ["harness/ext/src/lib.rs", "harness/src/main.rs"],
            "ext_lib_sha256": sha((HERE / "harness/ext/src/lib.rs").read_bytes()),
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "body_path": "body.hex",
            "body_encoding": "hex",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "has_lsda": built["has_lsda"],
            "build_command": BUILD_COMMAND,
            "relocations": relocs,
        },
        "comparison": res,
        "relocation_qualified": res["relocation_qualified"],
        "registered_in_byte_windows": True,
        "notes": (
            "Generic library code (vendored ruint serde support plus a compact JSON sequence "
            "writer) instantiated by the node, not first-party node logic. Uses "
            "#![forbid(unsafe_code)], zero external crates and the standard ThinLTO release "
            "profile with no special compiler flags. The one behaviorally neutral source choice "
            "made to reproduce cold-block order is described in README.md."
        ),
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated body.hex ({len(sb)} B) and evidence.json; "
        f"raw={res['raw_equal_bytes']}/{res['bytes']}, "
        f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocation_qualified={res['relocation_qualified']}"
    )


# name, offset, xor value, which body is mutated
MUTATIONS = [
    ("frame_size_0xb8", 0x0D, 0x01, "target"),
    ("text_length_offset_0xb0", 0x4D, 0x08, "target"),
    ("element_stride_0x10", 0xC3, 0x01, "target"),
    ("write_all_call_disp", 0x2A, 0x01, "target"),
    ("lower_hex_pointer_disp", 0x62, 0x01, "target"),
    ("writer_vtable_disp", 0x6E, 0x01, "target"),
    ("format_template_disp", 0x75, 0x01, "target"),
    ("error_constructor_got_disp", 0x190, 0x01, "target"),
    ("panic_location_disp", 0x1EE, 0x01, "target"),
    ("compiled_element_stride", 0xC3, 0x01, "source"),
]


def check_manifest() -> int:
    """Bind every packet file, including offline.log, to MANIFEST.sha256."""
    listed = {}
    for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        want, rel = line.split("  ", 1)
        if rel in listed:
            raise ValueError(f"Duplicate manifest entry {rel}")
        listed[rel] = want
    present = {
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file() and not {"target", "__pycache__"} & set(p.relative_to(HERE).parts)
    } - {"MANIFEST.sha256"}
    if present != set(listed):
        raise ValueError(f"Manifest file set mismatch: {sorted(present ^ set(listed))}")
    for rel, want in listed.items():
        if sha((HERE / rel).read_bytes()) != want:
            raise ValueError(f"MANIFEST.sha256 mismatch for {rel}")
    return len(listed)


def verify(rebuild: bool = False, controls: bool = True, quiet: bool = False):
    check_manifest()
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = read_body_hex(HERE / "body.hex")
    compiled, target = doc["compiled"], doc["target"]
    if sha(sb) != compiled["body_sha256"]:
        raise ValueError("body.hex decoded SHA-256 does not match evidence.json")
    for key, rel in (("ext_lib_sha256", "harness/ext/src/lib.rs"), ("main_sha256", "harness/src/main.rs")):
        if sha((HERE / rel).read_bytes()) != compiled[key]:
            raise ValueError(f"{rel} SHA-256 does not match evidence.json")

    data, secs, _offset, tb = load_target()
    if check_data_and_got_witnesses(data, secs) != doc["data_witnesses"]:
        raise ValueError("Data witnesses do not match evidence.json")
    provenance = check_provenance(data, secs)
    if provenance.pop("callees") != doc["callee_witnesses"]:
        raise ValueError("Callee witnesses do not match evidence.json")
    for key, value in provenance.items():
        if target.get(key) != value:
            raise ValueError(f"evidence.json target.{key} mismatch")
    if (target["fde_va"], target["cie_va"]) != (f"0x{TARGET_FDE_VA:x}", f"0x{TARGET_CIE_VA:x}"):
        raise ValueError("evidence.json FDE/CIE coordinates mismatch")
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    if f"FDE VA `0x{TARGET_FDE_VA:x}`" not in readme or f"CIE `0x{TARGET_CIE_VA:x}`" not in readme:
        raise ValueError("README.md FDE/CIE coordinates do not match the ELF .eh_frame")
    if sha(tb) != target["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(tb)
    relocs = compiled["relocations"]
    check_relocations(relocs)
    res = compare(sb, tb, relocs)
    check_comparison(res)
    if res != doc["comparison"]:
        raise ValueError("Comparison does not match evidence.json")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline rebuild did not reproduce body.hex bit-for-bit")
        if built["relocations"] != relocs:
            raise ValueError("Rebuilt relocations differ from evidence.json")

    rejected = []
    for name, off, xor_val, which in MUTATIONS if controls else []:
        bad = bytearray(tb if which == "target" else sb)
        bad[off] ^= xor_val
        try:
            if which == "target":
                check_target_witnesses(bytes(bad))
            else:
                check_comparison(compare(bytes(bad), tb, relocs))
        except ValueError as exc:
            rejected.append((name, str(exc)))
        else:
            raise AssertionError(f"Negative control {name} was NOT rejected")

    if not quiet:
        n = len(EXPECTED_WITNESS_SLOTS)
        print(
            f"OK: 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B) verified against {TARGET_SHA256[:12]}... "
            f"(raw_equal={res['raw_equal_bytes']}/{res['bytes']}, "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
            f"relocation_qualified={res['relocation_qualified']}, {n}/{n} external witnesses, "
            f"{provenance['tail_call_count']} tail caller)"
        )
        if rebuild:
            print("OK: offline rebuild reproduced body.hex and all relocations bit-for-bit")
        if controls:
            print(f"OK: {len(rejected)}/{len(MUTATIONS)} single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, provenance["tail_call_count"], len(rejected)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    if args.check or args.controls or args.rebuild or not args.generate:
        verify(rebuild=args.rebuild, controls=args.controls)


if __name__ == "__main__":
    main()
