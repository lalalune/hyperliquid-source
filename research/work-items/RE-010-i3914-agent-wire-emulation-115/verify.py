#!/usr/bin/env python3
"""RE-010 #3914: Offline #115 emulation of MainAgent & ExtraAgent wire serializers:
  - 0x3be9170..0x3be9435 (MainAgent pretty JSON, 709 B)
  - 0x3be99b0..0x3be9cb5 (ExtraAgent pretty JSON, 773 B)
  - 0x3be94c0..0x3be97c3 (ExtraAgent MessagePack struct-map/array, 771 B)
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All domain, JSON, MessagePack, hex-encoding, escaping, and chrono NaiveDateTime
formatting routines execute natively as real #115 machine code; only runtime
allocator/memcpy/panic GOT slots and RawVec::reserve (0x43bd910) are hooked.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3914-agent-wire-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3914-agent-wire-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile


from pathlib import Path

MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/src/agent_wire.rs', '../../../src/l1-shared/tests/agent_wire_emulation_115.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64_MAX = (1 << 64) - 1
RMP_OK_TAG = 0x8000000000000004

# Target serializer entry points.
FN_MAIN_JSON = 0x3BE9170
FN_EXTRA_JSON = 0x3BE99B0
FN_EXTRA_RMP = 0x3BE94C0

# Native helper entry points (100% real #115 instructions executed).
FN_JSON_FIELD_VALID = 0x46576F0
FN_JSON_FIELD_NAME = 0x4663600
FN_JSON_WRITE_KEY = 0x4713BA0
FN_JSON_HEX_ADDR = 0x3EE7590
FN_RMP_MAP_LEN = 0x3D4F9A0
FN_RMP_ARRAY_LEN = 0x3D50540
FN_RMP_WRITE_STR = 0x41C6610
FN_RMP_NEWTYPE_TIME = 0x419A5C0
FN_HEX_ENCODE = 0x2EABB50
FN_JSON_COLLECT_TIME = 0x4592EB0
FN_RMP_FORMAT_TIME = 0x41B0E20
FN_JSON_ESCAPE_STR = 0x46708B0
FN_RMP_MARKER_U8 = 0x3D52310
FN_TIME_DISPLAY_JSON = 0x46DD720
FN_ESC_WRITE_STR = 0x467F8C0
FN_ESC_WRITE_CHAR = 0x46E7D60
FN_STR_WRITE_STR = 0x41259E0
FN_STR_WRITE_CHAR = 0x41258D0
FN_NAIVE_DATE_FMT = 0x1628BC0
FN_NAIVE_TIME_FMT = 0x162A760
FN_CORE_FMT_WRITE = 0x1680500
FN_U32_FMT = 0x1688A20
FN_I32_FMT = 0x1688C00
FN_FMT_SIGN_PREFIX = 0x1686260
FN_FMT_PAD_INTEGRAL = 0x167E9D0

# Runtime Vec growth routine hooked cleanly on the emulator heap.
FN_RAWVEC_RESERVE = 0x43BD910

# Exact .eh_frame FDE intervals (27 linearly decoded + 1 runtime-native pad_integral).
DECODED_FDES = {
    FN_MAIN_JSON: (0x3BE9170, 0x3BE9435, "main_agent_pretty_json"),
    FN_EXTRA_JSON: (0x3BE99B0, 0x3BE9CB5, "extra_agent_pretty_json"),
    FN_EXTRA_RMP: (0x3BE94C0, 0x3BE97C3, "extra_agent_msgpack"),
    FN_JSON_FIELD_VALID: (0x46576F0, 0x46577EE, "json_field_valid_until"),
    FN_JSON_FIELD_NAME: (0x4663600, 0x4663742, "json_field_name"),
    FN_JSON_WRITE_KEY: (0x4713BA0, 0x4713DA8, "json_write_object_key"),
    FN_JSON_HEX_ADDR: (0x3EE7590, 0x3EE7694, "json_serialize_hex_addr"),
    FN_RMP_MAP_LEN: (0x3D4F9A0, 0x3D4FAC3, "rmp_write_map_len"),
    FN_RMP_ARRAY_LEN: (0x3D50540, 0x3D50663, "rmp_write_array_len"),
    FN_RMP_WRITE_STR: (0x41C6610, 0x41C6824, "rmp_write_str"),
    FN_RMP_NEWTYPE_TIME: (0x419A5C0, 0x419A66C, "rmp_serialize_newtype_time"),
    FN_HEX_ENCODE: (0x2EABB50, 0x2EABCDE, "hex_encode_prefixed"),
    FN_JSON_COLLECT_TIME: (0x4592EB0, 0x4592FF3, "json_collect_str_time"),
    FN_RMP_FORMAT_TIME: (0x41B0E20, 0x41B0F71, "rmp_format_and_write_time"),
    FN_JSON_ESCAPE_STR: (0x46708B0, 0x4670AD8, "json_escape_str_bytes"),
    FN_RMP_MARKER_U8: (0x3D52310, 0x3D5235E, "rmp_marker_to_u8"),
    FN_TIME_DISPLAY_JSON: (0x46DD720, 0x46DD771, "naive_datetime_display_json"),
    FN_ESC_WRITE_STR: (0x467F8C0, 0x467F8D0, "escape_writer_write_str"),
    FN_ESC_WRITE_CHAR: (0x46E7D60, 0x46E7E02, "escape_writer_write_char"),
    FN_STR_WRITE_STR: (0x41259E0, 0x4125A4C, "string_write_str"),
    FN_STR_WRITE_CHAR: (0x41258D0, 0x41259DE, "string_write_char"),
    FN_NAIVE_DATE_FMT: (0x1628BC0, 0x1628DCF, "naive_date_fmt"),
    FN_NAIVE_TIME_FMT: (0x162A760, 0x162A996, "naive_time_fmt"),
    FN_CORE_FMT_WRITE: (0x1680500, 0x16806C0, "core_fmt_write"),
    FN_U32_FMT: (0x1688A20, 0x1688B1B, "u32_fmt"),
    FN_I32_FMT: (0x1688C00, 0x1688D14, "i32_fmt"),
    FN_FMT_SIGN_PREFIX: (0x1686260, 0x16862B4, "fmt_write_sign_prefix"),
}

ALL_FDES = dict(DECODED_FDES)
ALL_FDES[FN_FMT_PAD_INTEGRAL] = (0x167E9D0, 0x167EEC1, "fmt_pad_integral")

# Pinned R_X86_64_RELATIVE GOT & vtable slots.
RELATIVE_SLOTS = {
    0x64E4D08: FN_HEX_ENCODE,
    0x64E1158: FN_NAIVE_DATE_FMT,
    0x64E1160: FN_NAIVE_TIME_FMT,
    0x64DF6F0: FN_CORE_FMT_WRITE,
    0x64E0270: FN_U32_FMT,
    0x64E02E0: FN_I32_FMT,
    0x64DFA00: FN_FMT_PAD_INTEGRAL,
    0x64E13D8: 0x946DCC,  # serde_json ESCAPE table (256 B)
    0x64E13E0: 0x946ECC,  # lowercase hex digits table (16 B)
    0x648F598 + 0x18: FN_ESC_WRITE_STR,
    0x648F598 + 0x20: FN_ESC_WRITE_CHAR,
    0x64820F8 + 0x18: FN_STR_WRITE_STR,
    0x64820F8 + 0x20: FN_STR_WRITE_CHAR,
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF520: 0x1681DA0,  # panic_const_add_overflow
    0x64DF848: 0x1681E40,  # panic_const_sub_overflow
    0x64DF620: 0x1680CBF,  # panic_bounds_check
    0x64DF730: 0x1680E60,  # panic
    0x64DF770: 0x1680BD0,  # expect_failed / panic_display
    0x64DF6A0: 0x1680C30,  # Result::unwrap_failed
}

SLOT_MEMCPY = 0x64DF508
SLOT_ALLOC = 0x64DF480
SLOT_DEALLOC = 0x64DF4A0
SLOT_ADD_OVF = 0x64DF520
SLOT_SUB_OVF = 0x64DF848
SLOT_BOUNDS = 0x64DF620
SLOT_PANIC = 0x64DF730
SLOT_EXPECT = 0x64DF770
SLOT_UNWRAP = 0x64DF6A0

PINNED_RODATA = {
    0x7B9B11: b"n",
    0x7BA88C: b"v",
    0x7B9B35: b"a",
    0x459F78: b"Time",
    0x455D40: b"0123456789abcdef",
    0x946ECC: b"0123456789abcdef",
}

PINNED_LOCATIONS = {
    0x64787E0: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 2022, 9),
    0x64787C8: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 2032, 9),
    0x6493AD0: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 664, 42),
    0x648F5C8: ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 451, 52),
    0x6482128: ("library/alloc/src/string.rs", 2916, 14),
    0x6405468: ("/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/naive/internals.rs", 264, 27),
}

# Sentinel addresses for synthetic runtime GOT hooks.
MARK_MEMCPY = x.MARK_BASE + 0x10
MARK_ALLOC = x.MARK_BASE + 0x20
MARK_DEALLOC = x.MARK_BASE + 0x30
MARK_ADD_OVF = x.MARK_BASE + 0x40
MARK_SUB_OVF = x.MARK_BASE + 0x50
MARK_BOUNDS = x.MARK_BASE + 0x60
MARK_PANIC = x.MARK_BASE + 0x70
MARK_EXPECT = x.MARK_BASE + 0x80
MARK_UNWRAP = x.MARK_BASE + 0x90

# Surgical 1-byte ELF mutants across all 3 serializers and key callees.
# Tuple: (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    (0x3BE91B1, 0x7B, 0x5B, 0x3BE91AE, "c604017b", "0x3be9170 MainAgent JSON open brace '{' -> '['"),
    (0x3BE91C7, 0x74, 0x75, 0x3BE91C7, "742a", "0x3be9170 MainAgent JSON valid_until None skip je -> jne"),
    (0x3BE9214, 0x0C, 0x08, 0x3BE9211, "4883c30c", "0x3be9170 MainAgent JSON address offset +0xc -> +0x8"),
    (0x3BE9239, 0x3A, 0x3B, 0x3BE9235, "66c704303a20", "0x3be9170 MainAgent JSON ': ' -> '; '"),
    (0x3BE933C, 0x7D, 0x5D, 0x3BE9338, "42c604307d", "0x3be9170 MainAgent JSON close brace '}' -> ']'"),
    (0x3BE9A0B, 0x74, 0x75, 0x3BE9A0B, "742f", "0x3be99b0 ExtraAgent JSON empty name skip je -> jne"),
    (0x3BE9A38, 0x75, 0x74, 0x3BE9A38, "750d", "0x3be99b0 ExtraAgent JSON valid_until skip jne -> je"),
    (0x3BE9A99, 0x24, 0x20, 0x3BE9A96, "4883c324", "0x3be99b0 ExtraAgent JSON address offset +0x24 -> +0x20"),
    (0x3BE9BD6, 0x7D, 0x5D, 0x3BE9BD2, "42c604307d", "0x3be99b0 ExtraAgent JSON close brace '}' -> ']'"),
    (0x3BE94F8, 0x02, 0x03, 0x3BE94F6, "83c202", "0x3be94c0 ExtraAgent RMP field count add edx,2 -> 3"),
    (0x3BE94FE, 0x74, 0x75, 0x3BE94FE, "742d", "0x3be94c0 ExtraAgent RMP map vs array je -> jne"),
    (0x3BE9580, 0x6E, 0x6D, 0x3BE957D, "c604016e", "0x3be94c0 ExtraAgent RMP key 'n' -> 'm'"),
    (0x3BE95D7, 0x76, 0x77, 0x3BE95D4, "c6043176", "0x3be94c0 ExtraAgent RMP key 'v' -> 'w'"),
    (0x3BE963D, 0x61, 0x62, 0x3BE963A, "c6043161", "0x3be94c0 ExtraAgent RMP key 'a' -> 'b'"),
    (0x2EABB65, 0x30, 0x31, 0x2EABB62, "66c7073078", "0x2eabb50 hex_encode_prefixed '0x' -> '1x'"),
    (0x46DD745, 0x54, 0x20, 0x46DD744, "be54000000", "0x46dd720 JSON NaiveDateTime separator 'T' -> ' '"),
    (0x41B0E92, 0x54, 0x20, 0x41B0E91, "be54000000", "0x41b0e20 RMP NaiveDateTime separator 'T' -> ' '"),
    (0x46709CB, 0x5C, 0x2F, 0x46709C8, "c604305c", "0x46708b0 JSON string escape prefix '\\' -> '/'"),
]

# Isolated Rust mutants against src/l1-shared/src/agent_wire.rs.
RUST_MUTANTS = [
    (
        "hex_uppercase_table",
        'const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";',
        'const HEX_LOWER: &[u8; 16] = b"0123456789ABCDEF";',
    ),
    (
        "main_json_key_v_wrong",
        '    let mut first = true;\n    if let Some(valid_until) = agent.valid_until {\n        write_json_key(out, state, &mut first, b"v");',
        '    let mut first = true;\n    if let Some(valid_until) = agent.valid_until {\n        write_json_key(out, state, &mut first, b"x");',
    ),
    (
        "extra_json_empty_name_not_omitted",
        '    if !agent.name.is_empty() {\n        write_json_key(out, state, &mut first, b"n");',
        '    if true {\n        write_json_key(out, state, &mut first, b"n");',
    ),
    (
        "json_escape_backslash_broken",
        "            b'\\\\' => b'\\\\',",
        "            b'\\\\' => b'/',",
    ),
    (
        "json_escape_control_u00_broken",
        '            out.extend_from_slice(b"\\\\u00");',
        '            out.extend_from_slice(b"\\\\x00");',
    ),
    (
        "rmp_map_array_inverted",
        '    let is_map = mode == MsgPackStructMode::Map;',
        '    let is_map = mode != MsgPackStructMode::Map;',
    ),
    (
        "rmp_field_count_always_three",
        '    let field_count = 1u8 + u8::from(has_name) + u8::from(has_valid_until);',
        '    let field_count = 3u8;',
    ),
    (
        "rmp_key_n_wrong",
        "            out.extend_from_slice(&[0xa1, b'n']);",
        "            out.extend_from_slice(&[0xa1, b'm']);",
    ),
    (
        "rmp_key_v_wrong",
        "            out.extend_from_slice(&[0xa1, b'v']);",
        "            out.extend_from_slice(&[0xa1, b'w']);",
    ),
    (
        "rmp_key_a_wrong",
        "        out.extend_from_slice(&[0xa1, b'a']);",
        "        out.extend_from_slice(&[0xa1, b'b']);",
    ),
    (
        "rmp_str_fixstr_boundary_off_by_one",
        '    if len < 32 {',
        '    if len <= 32 {',
    ),
    (
        "datetime_separator_space",
        "        out.push(b'T');",
        "        out.push(b' ');",
    ),
    (
        "datetime_leap_second_omitted",
        '        let second = (self.secs % 60) + leap;',
        '        let second = self.secs % 60;',
    ),
    (
        "datetime_frac_6digit_as_9",
        '            } else if nano % 1_000 == 0 {\n                push_ndigits(out, nano / 1_000, 6);',
        '            } else if nano % 1_000 == 0 {\n                push_ndigits(out, nano / 1_000, 9);',
    ),
]


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, count):
    off = image.offset(va)
    return bytes(image.blob[off:off + count])


# Exact proleptic Gregorian -> chrono packed ymdf (matching node115_date_from_ce_days).
def is_leap_year(year):
    y = year % 400
    return y % 4 == 0 and (y % 100 != 0 or y == 0)


def days_in_month(year, month):
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    if month == 2:
        return 29 if is_leap_year(year) else 28
    raise ValueError(month)


def year_start(low):
    return 365 * low + (low + 3) // 4 - (low + 99) // 100 + (low + 399) // 400


def pack_date(year, month, day):
    require(-262143 <= year <= 262142, "year out of chrono range")
    ordinal = day + sum(days_in_month(year, m) for m in range(1, month))
    low = year % 400
    start = year_start(low)
    common = 0 if is_leap_year(year) else 8
    flags = common | ((start + 3) % 7 + 1)
    return (((year & 0xFFFFFFFF) << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


def make_ts(year, month, day, hour, minute, second, frac=0):
    ymdf = pack_date(year, month, day)
    secs = hour * 3600 + minute * 60 + second
    return {"ymdf": ymdf, "secs": secs, "frac": frac}


def model_iso8601(ts):
    ymdf, secs, frac = ts["ymdf"], ts["secs"], ts["frac"]
    year = ymdf - (1 << 32) if ymdf & 0x80000000 else ymdf
    year >>= 13
    of = (ymdf >> 3) & 0x3FF
    if of >= 0x2DD:
        return ("panic", "bounds_check", PINNED_LOCATIONS[0x6405468])
    ordinal = of >> 1
    common = (of & 1) != 0
    mdays = [31, 28 if common else 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    rem = ordinal
    month = 0
    for idx, d in enumerate(mdays, 1):
        if rem <= d:
            month = idx
            break
        rem -= d
    day = rem
    if 0 <= year < 10000:
        y_str = f"{year:04d}"
    else:
        y_str = f"{year:+05d}"
    hour = secs // 3600
    if (hour & 0xFF) > 99:
        return ("panic", "hour_overflow", None)
    minute = (secs // 60) % 60
    leap = 1 if frac >= 1_000_000_000 else 0
    second = (secs % 60) + leap
    nano = frac - 1_000_000_000 if leap else frac
    base = f"{y_str}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"
    if nano == 0:
        return ("ok", base)
    if nano % 1_000_000 == 0:
        return ("ok", f"{base}.{nano // 1_000_000:03d}")
    if nano % 1_000 == 0:
        return ("ok", f"{base}.{nano // 1_000:06d}")
    return ("ok", f"{base}.{nano:09d}")


def model_json_escape(data):
    out = bytearray()
    for b in data:
        if b == 0x22:
            out.extend(b'\\"')
        elif b == 0x5C:
            out.extend(b"\\\\")
        elif b == 0x08:
            out.extend(b"\\b")
        elif b == 0x09:
            out.extend(b"\\t")
        elif b == 0x0A:
            out.extend(b"\\n")
        elif b == 0x0C:
            out.extend(b"\\f")
        elif b == 0x0D:
            out.extend(b"\\r")
        elif b < 0x20:
            out.extend(f"\\u00{b:02x}".encode("ascii"))
        else:
            out.append(b)
    return bytes(out)


def model_rmp_str(data):
    n = len(data)
    if n < 32:
        hdr = bytes([0xA0 | n])
    elif n < 256:
        hdr = bytes([0xD9, n])
    elif n < 65536:
        hdr = struct.pack(">BH", 0xDA, n)
    else:
        hdr = struct.pack(">BI", 0xDB, n)
    return hdr + data


def model_case(case):
    kind = case["kind"]
    addr_hex = ("0x" + case["address"]).encode("ascii")
    prefix = bytes.fromhex(case["prefix_hex"])
    ts = case["valid_until"]

    if kind in ("main_json", "extra_json"):
        cur_indent = case["current_indent"]
        indent = bytes.fromhex(case["indent_hex"])
        if cur_indent == U64_MAX:
            return {
                "status": "panic",
                "panic_kind": "add_overflow",
                "panic_location": list(PINNED_LOCATIONS[0x64787E0]),
            }
        out = bytearray(prefix)
        out.append(ord("{"))
        inner_indent = indent * (cur_indent + 1)
        first = True

        def emit_key(k):
            nonlocal first
            if first:
                out.append(ord("\n"))
                first = False
            else:
                out.extend(b",\n")
            out.extend(inner_indent)
            out.extend(b'"' + k + b'": ')

        if kind == "extra_json":
            name = bytes.fromhex(case["name_hex"]) * case["name_repeat"]
            if len(name) > 0:
                emit_key(b"n")
                out.append(ord('"'))
                out.extend(model_json_escape(name))
                out.append(ord('"'))

        if ts is not None:
            emit_key(b"v")
            res = model_iso8601(ts)
            if res[0] == "panic":
                if res[1] == "bounds_check":
                    return {
                        "status": "panic",
                        "panic_kind": "bounds_check",
                        "panic_location": list(res[2]),
                    }
                return {
                    "status": "panic",
                    "panic_kind": "expect_err",
                    "panic_location": list(PINNED_LOCATIONS[0x648F5C8]),
                }
            out.append(ord('"'))
            out.extend(res[1].encode("ascii"))
            out.append(ord('"'))

        emit_key(b"a")
        out.append(ord('"'))
        out.extend(addr_hex)
        out.append(ord('"'))

        out.append(ord("\n"))
        out.extend(indent * cur_indent)
        out.append(ord("}"))
        return {
            "status": "ok",
            "output_hex": out.hex(),
            "final_current_indent": cur_indent,
            "final_has_value": True,
        }

    # extra_rmp
    name = bytes.fromhex(case["name_hex"]) * case["name_repeat"]
    is_map = case["struct_map"]
    count = 1 + (1 if len(name) > 0 else 0) + (1 if ts is not None else 0)
    out = bytearray(prefix)
    out.append((0x80 if is_map else 0x90) | count)
    if len(name) > 0:
        if is_map:
            out.extend(b"\xa1n")
        out.extend(model_rmp_str(name))
    if ts is not None:
        if is_map:
            out.extend(b"\xa1v")
        res = model_iso8601(ts)
        if res[0] == "panic":
            if res[1] == "bounds_check":
                return {
                    "status": "panic",
                    "panic_kind": "bounds_check",
                    "panic_location": list(res[2]),
                }
            return {
                "status": "panic",
                "panic_kind": "unwrap_failed",
                "panic_location": list(PINNED_LOCATIONS[0x6482128]),
            }
        out.extend(model_rmp_str(res[1].encode("ascii")))
    if is_map:
        out.extend(b"\xa1a")
    out.extend(model_rmp_str(addr_hex))
    return {
        "status": "ok",
        "output_hex": out.hex(),
        "rmp_tag": hex(RMP_OK_TAG),
    }


def emulate_case(image, case, patches=None, poison_byte=x.STACK_MARK, *, rmp=None):
    m = x.Machine(image, patches=patches)
    m.memory.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    m.memory.reset()

    rel = image.relative()
    # Populate real RELATIVE GOT & vtable pointers so indirect calls execute real #115 code.
    for slot, target in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = target

    # Override runtime allocator / memcpy / panic GOT slots with synthetic marks.
    m.memory.statics[SLOT_MEMCPY] = MARK_MEMCPY
    m.memory.statics[SLOT_ALLOC] = MARK_ALLOC
    m.memory.statics[SLOT_DEALLOC] = MARK_DEALLOC
    m.memory.statics[SLOT_ADD_OVF] = MARK_ADD_OVF
    m.memory.statics[SLOT_SUB_OVF] = MARK_SUB_OVF
    m.memory.statics[SLOT_BOUNDS] = MARK_BOUNDS
    m.memory.statics[SLOT_PANIC] = MARK_PANIC
    m.memory.statics[SLOT_EXPECT] = MARK_EXPECT
    m.memory.statics[SLOT_UNWRAP] = MARK_UNWRAP

    m.real = frozenset(ALL_FDES.keys())

    heap_cursor = [x.HEAP_BASE + 0x1000]

    def bump_alloc(size, align=8):
        align = max(align, 8)
        addr = (heap_cursor[0] + align - 1) & ~(align - 1)
        end = addr + max(size, 1)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        heap_cursor[0] = end
        return addr

    def hook_rawvec_reserve(mach):
        vec_ptr = mach.regs[x.RDI]
        cur_len = mach.regs[x.RSI]
        additional = mach.regs[x.RDX]
        elem_align = mach.regs[x.RCX]
        elem_size = mach.regs[x.R8]
        require(elem_size == 1 and elem_align == 1, "unexpected Vec element layout")
        old_cap = mach.memory.read(vec_ptr, 8)
        old_buf = mach.memory.read(vec_ptr + 8, 8)
        needed = cur_len + additional
        new_cap = max(needed, old_cap * 2, 8)
        new_buf = bump_alloc(new_cap, 8)
        if cur_len > 0 and old_cap > 0:
            mach.memory.copy(new_buf, old_buf, cur_len)
        mach.memory.write(vec_ptr, 8, new_cap)
        mach.memory.write(vec_ptr + 8, 8, new_buf)

    def hook_memcpy(mach):
        dst = mach.regs[x.RDI]
        src = mach.regs[x.RSI]
        n = mach.regs[x.RDX]
        if n > 0:
            mach.memory.copy(dst, src, n)
        mach.regs[x.RAX] = dst

    def hook_alloc(mach):
        size = mach.regs[x.RDI]
        align = mach.regs[x.RSI]
        mach.regs[x.RAX] = bump_alloc(size, align)

    def hook_dealloc(mach):
        pass

    panic_info = {}

    def make_panic_hook(kind, loc_reg):
        def _hook(mach):
            loc_va = mach.regs[loc_reg]
            panic_info["kind"] = kind
            panic_info["location"] = list(image.location(loc_va, rel))
            raise x.Panicked(kind)
        return _hook

    m.calls = {
        FN_RAWVEC_RESERVE: hook_rawvec_reserve,
    }
    m.slots = {
        MARK_MEMCPY: hook_memcpy,
        MARK_ALLOC: hook_alloc,
        MARK_DEALLOC: hook_dealloc,
        MARK_ADD_OVF: make_panic_hook("add_overflow", x.RDI),
        MARK_SUB_OVF: make_panic_hook("sub_overflow", x.RDI),
        MARK_BOUNDS: make_panic_hook("bounds_check", x.RDX),
        MARK_PANIC: make_panic_hook("panic", x.RDX),
        MARK_EXPECT: make_panic_hook("expect_err", x.RDX),
        MARK_UNWRAP: make_panic_hook("unwrap_failed", x.R8),
    }

    # Fixed layout in low heap region [HEAP_BASE .. HEAP_BASE + 0x1000).
    OUT_ADDR = x.HEAP_BASE + 0x000
    AGENT_ADDR = x.HEAP_BASE + 0x100
    SER_ADDR = x.HEAP_BASE + 0x200
    VEC_ADDR = x.HEAP_BASE + 0x300
    INDENT_ADDR = x.HEAP_BASE + 0x400

    # Prepare output Vec<u8>.
    prefix = bytes.fromhex(case["prefix_hex"])
    init_cap = max(case["initial_cap"], len(prefix))
    if init_cap > 0:
        buf_ptr = bump_alloc(init_cap, 8)
        if prefix:
            m.memory.put_bytes(buf_ptr, prefix)
    else:
        buf_ptr = 1  # Rust non-null dangling pointer for 0-cap Vec<u8>

    kind = case["kind"]
    addr_bytes = bytes.fromhex(case["address"])
    require(len(addr_bytes) == 20, "address must be 20 bytes")
    ts = case["valid_until"]

    def write_option_ts(base):
        if ts is None:
            m.memory.write(base, 4, 0)
            m.memory.write(base + 4, 4, poison_byte * 0x01010101)
            m.memory.write(base + 8, 4, poison_byte * 0x01010101)
        else:
            m.memory.write(base, 4, ts["ymdf"])
            m.memory.write(base + 4, 4, ts["secs"])
            m.memory.write(base + 8, 4, ts["frac"])

    try:
        if kind == "main_json":
            # MainAgent: +0x00 Option<NaiveDateTime> (12 B), +0x0c Address (20 B)
            write_option_ts(AGENT_ADDR)
            m.memory.put_bytes(AGENT_ADDR + 0x0C, addr_bytes)

            # Vec<u8> at VEC_ADDR: +0x00 cap, +0x08 ptr, +0x10 len
            m.memory.write(VEC_ADDR, 8, init_cap)
            m.memory.write(VEC_ADDR + 8, 8, buf_ptr)
            m.memory.write(VEC_ADDR + 0x10, 8, len(prefix))

            # PrettyFormatter Serializer at SER_ADDR
            indent = bytes.fromhex(case["indent_hex"])
            if indent:
                m.memory.put_bytes(INDENT_ADDR, indent)
                indent_ptr = INDENT_ADDR
            else:
                indent_ptr = 1
            m.memory.write(SER_ADDR + 0x00, 8, VEC_ADDR)
            m.memory.write(SER_ADDR + 0x08, 8, indent_ptr)
            m.memory.write(SER_ADDR + 0x10, 8, len(indent))
            m.memory.write(SER_ADDR + 0x18, 8, case["current_indent"])
            m.memory.write(SER_ADDR + 0x20, 1, 0)

            ret = m.run(FN_MAIN_JSON, {x.RDI: AGENT_ADDR, x.RSI: SER_ADDR})
            require(ret == 0, "MainAgent JSON returned non-zero error pointer %#x" % ret)

            final_ptr = m.memory.read(VEC_ADDR + 8, 8)
            final_len = m.memory.read(VEC_ADDR + 0x10, 8)
            out_bytes = m.memory.bytes_at(final_ptr, final_len) if final_len else b""
            result = {
                "status": "ok",
                "output_hex": out_bytes.hex(),
                "final_current_indent": m.memory.read(SER_ADDR + 0x18, 8),
                "final_has_value": bool(m.memory.read(SER_ADDR + 0x20, 1)),
            }

        elif kind == "extra_json":
            # ExtraAgent: +0x00 String (cap, ptr, len), +0x18 Option<NaiveDateTime>, +0x24 Address
            name_bytes = bytes.fromhex(case["name_hex"]) * case["name_repeat"]
            if name_bytes:
                name_ptr = bump_alloc(len(name_bytes), 8)
                m.memory.put_bytes(name_ptr, name_bytes)
                m.memory.write(AGENT_ADDR + 0x00, 8, len(name_bytes))
                m.memory.write(AGENT_ADDR + 0x08, 8, name_ptr)
                m.memory.write(AGENT_ADDR + 0x10, 8, len(name_bytes))
            else:
                m.memory.write(AGENT_ADDR + 0x00, 8, 0)
                m.memory.write(AGENT_ADDR + 0x08, 8, 1)
                m.memory.write(AGENT_ADDR + 0x10, 8, 0)
            write_option_ts(AGENT_ADDR + 0x18)
            m.memory.put_bytes(AGENT_ADDR + 0x24, addr_bytes)

            m.memory.write(VEC_ADDR, 8, init_cap)
            m.memory.write(VEC_ADDR + 8, 8, buf_ptr)
            m.memory.write(VEC_ADDR + 0x10, 8, len(prefix))

            indent = bytes.fromhex(case["indent_hex"])
            if indent:
                m.memory.put_bytes(INDENT_ADDR, indent)
                indent_ptr = INDENT_ADDR
            else:
                indent_ptr = 1
            m.memory.write(SER_ADDR + 0x00, 8, VEC_ADDR)
            m.memory.write(SER_ADDR + 0x08, 8, indent_ptr)
            m.memory.write(SER_ADDR + 0x10, 8, len(indent))
            m.memory.write(SER_ADDR + 0x18, 8, case["current_indent"])
            m.memory.write(SER_ADDR + 0x20, 1, 0)

            ret = m.run(FN_EXTRA_JSON, {x.RDI: AGENT_ADDR, x.RSI: SER_ADDR})
            require(ret == 0, "ExtraAgent JSON returned non-zero error pointer %#x" % ret)

            final_ptr = m.memory.read(VEC_ADDR + 8, 8)
            final_len = m.memory.read(VEC_ADDR + 0x10, 8)
            out_bytes = m.memory.bytes_at(final_ptr, final_len) if final_len else b""
            result = {
                "status": "ok",
                "output_hex": out_bytes.hex(),
                "final_current_indent": m.memory.read(SER_ADDR + 0x18, 8),
                "final_has_value": bool(m.memory.read(SER_ADDR + 0x20, 1)),
            }

        elif kind in ("main_rmp", "extra_rmp"):
            entry, borrowed = FN_EXTRA_RMP, False
            if rmp is not None:
                entry, borrowed, allowed, pointers, reserve = rmp
                m.real |= frozenset(allowed)
                m.calls[reserve] = hook_rawvec_reserve
                for slot, target in pointers.items():
                    require(rel[slot] == target, "agent helper pointer")
                    m.memory.statics[slot] = target
            offset = 0
            if kind == "extra_rmp":
                name_bytes = bytes.fromhex(case["name_hex"]) * case["name_repeat"]
                if name_bytes:
                    name_ptr = bump_alloc(len(name_bytes), 8)
                    m.memory.put_bytes(name_ptr, name_bytes)
                    m.memory.write(AGENT_ADDR + 0x00, 8, len(name_bytes))
                    m.memory.write(AGENT_ADDR + 0x08, 8, name_ptr)
                    m.memory.write(AGENT_ADDR + 0x10, 8, len(name_bytes))
                else:
                    m.memory.write(AGENT_ADDR + 0x00, 8, 0)
                    m.memory.write(AGENT_ADDR + 0x08, 8, 1)
                    m.memory.write(AGENT_ADDR + 0x10, 8, 0)
                offset = 0x18
            else:
                require(rmp is not None, "missing MainAgent writer")
            write_option_ts(AGENT_ADDR + offset)
            m.memory.put_bytes(AGENT_ADDR + offset + 12, addr_bytes)

            # The borrowed serializer holds a Vec pointer in place of its three words.
            vec = VEC_ADDR if borrowed else SER_ADDR
            if borrowed:
                m.memory.write(SER_ADDR, 8, vec)
                # RawVec's fallible path calls realloc(ptr, new_size) for u8.
                def grow_bytes(mach):
                    old, size = mach.regs[x.RDI], mach.regs[x.RSI]
                    capacity = mach.memory.read(vec, 8)
                    length = mach.memory.read(vec + 16, 8)
                    require(old == mach.memory.read(vec + 8, 8) and length <= capacity < size,
                            "unexpected byte buffer reallocation")
                    new = bump_alloc(size)
                    mach.memory.copy(new, old, length)
                    mach.regs[x.RAX] = new

                require(rel[0x64DF588] == 0x635A7A0, "realloc slot")
                m.memory.statics[0x64DF588] = rel[0x64DF588]
                m.slots[rel[0x64DF588]] = grow_bytes
            m.memory.write(vec, 8, init_cap)
            m.memory.write(vec + 8, 8, buf_ptr)
            m.memory.write(vec + 16, 8, len(prefix))
            m.memory.write(SER_ADDR + (11 if borrowed else 27), 1, int(case["struct_map"]))

            ret = m.run(entry, {x.RDI: OUT_ADDR, x.RSI: AGENT_ADDR, x.RDX: SER_ADDR})
            require(ret == OUT_ADDR, "agent RMP sret mismatch: %#x" % ret)

            rmp_tag = m.memory.read(OUT_ADDR, 8)
            final_ptr = m.memory.read(vec + 8, 8)
            final_len = m.memory.read(vec + 16, 8)
            out_bytes = m.memory.bytes_at(final_ptr, final_len) if final_len else b""
            result = {
                "status": "ok",
                "output_hex": out_bytes.hex(),
                "rmp_tag": hex(rmp_tag),
            }
        else:
            raise ValueError("unknown kind: " + kind)
    except x.Panicked:
        result = {
            "status": "panic",
            "panic_kind": panic_info["kind"],
            "panic_location": panic_info["location"],
        }

    return result, m.seen, m.steps


def build_cases():
    ZERO_ADDR = "00" * 20
    FF_ADDR = "ff" * 20
    MIX_ADDR = "0123456789abcdef00112233445566778899aabb"
    LOW_NIBBLE_ADDR = "0a0000000000000000000000000000000000000f"

    def mk(cid, kind, address, valid_until=None, name=b"", name_repeat=1,
           indent=b"  ", current_indent=0, struct_map=False, prefix=b"", initial_cap=0):
        return {
            "id": cid,
            "kind": kind,
            "address": address,
            "valid_until": valid_until,
            "name_hex": name.hex(),
            "name_repeat": name_repeat,
            "indent_hex": indent.hex(),
            "current_indent": current_indent,
            "struct_map": struct_map,
            "prefix_hex": prefix.hex(),
            "initial_cap": initial_cap,
        }

    ts_plain = make_ts(2025, 1, 2, 3, 4, 5, 0)
    ts_leap_ms = make_ts(2024, 2, 29, 23, 59, 59, 500_000_000)
    ts_us = make_ts(2025, 12, 31, 12, 34, 56, 123_000)
    ts_ns = make_ts(1970, 1, 1, 0, 0, 0, 1)
    ts_leapsec_0 = make_ts(2016, 12, 31, 23, 59, 59, 1_000_000_000)
    ts_leapsec_ns = make_ts(2016, 12, 31, 23, 59, 59, 1_123_456_789)
    ts_y0 = make_ts(0, 1, 1, 0, 0, 0, 0)
    ts_y9999 = make_ts(9999, 12, 31, 23, 59, 59, 999_000_000)
    ts_neg1 = make_ts(-1, 6, 15, 8, 9, 10, 0)
    ts_y10000 = make_ts(10000, 3, 1, 0, 0, 0, 0)
    ts_min_32b = make_ts(-262143, 12, 31, 23, 59, 59, 1_999_999_999)  # 32-byte ISO-8601 string!
    ts_max_31b = make_ts(10000, 12, 31, 23, 59, 59, 999_999_999)      # 31-byte ISO-8601 string!
    ts_max_yr = make_ts(262142, 1, 1, 0, 0, 0, 500_000)
    ts_bad_of = {"ymdf": 0x2DD << 3, "secs": 0, "frac": 0}
    ts_bad_hour = {"ymdf": ts_plain["ymdf"], "secs": 360_000, "frac": 0}

    cases = [
        # --- 0x3be9170: MainAgent pretty JSON (19 vectors) ---
        mk("main_json_none_zero_addr", "main_json", ZERO_ADDR, None, initial_cap=53),
        mk("main_json_none_ff_addr", "main_json", FF_ADDR, None, initial_cap=54),
        mk("main_json_none_leading_zero_nibble", "main_json", LOW_NIBBLE_ADDR, None, initial_cap=0),
        mk("main_json_some_plain", "main_json", MIX_ADDR, ts_plain, initial_cap=0),
        mk("main_json_some_leap_day_ms", "main_json", MIX_ADDR, ts_leap_ms, initial_cap=128),
        mk("main_json_some_us", "main_json", MIX_ADDR, ts_us, initial_cap=0),
        mk("main_json_some_ns", "main_json", MIX_ADDR, ts_ns, initial_cap=0),
        mk("main_json_some_leap_second_zero", "main_json", MIX_ADDR, ts_leapsec_0, initial_cap=128),
        mk("main_json_some_leap_second_ns", "main_json", MIX_ADDR, ts_leapsec_ns, initial_cap=0),
        mk("main_json_some_year_0000", "main_json", MIX_ADDR, ts_y0, initial_cap=128),
        mk("main_json_some_year_9999", "main_json", MIX_ADDR, ts_y9999, initial_cap=128),
        mk("main_json_some_year_neg1", "main_json", MIX_ADDR, ts_neg1, initial_cap=0),
        mk("main_json_some_year_10000", "main_json", MIX_ADDR, ts_y10000, initial_cap=0),
        mk("main_json_some_extreme_min_year", "main_json", MIX_ADDR, ts_min_32b, initial_cap=0),
        mk("main_json_nested_tab_prefix_tight", "main_json", MIX_ADDR, ts_plain,
           indent=b"\t", current_indent=2, prefix=b"agent=", initial_cap=93),
        mk("main_json_nested_empty_indent", "main_json", MIX_ADDR, ts_plain,
           indent=b"", current_indent=3, initial_cap=0),
        mk("main_json_panic_indent_overflow", "main_json", MIX_ADDR, None, current_indent=U64_MAX),
        mk("main_json_panic_invalid_packed_date", "main_json", MIX_ADDR, ts_bad_of),
        mk("main_json_panic_hour_overflow", "main_json", MIX_ADDR, ts_bad_hour),

        # --- 0x3be99b0: ExtraAgent pretty JSON (13 vectors) ---
        mk("extra_json_empty_name_none_valid", "extra_json", ZERO_ADDR, None, name=b"", initial_cap=53),
        mk("extra_json_empty_name_some_valid", "extra_json", MIX_ADDR, ts_plain, name=b"", initial_cap=0),
        mk("extra_json_name_none_valid", "extra_json", LOW_NIBBLE_ADDR, None, name=b"bot-1", initial_cap=70),
        mk("extra_json_name_some_valid", "extra_json", FF_ADDR, ts_leap_ms, name=b"bot-2", initial_cap=0),
        mk("extra_json_all_escapes", "extra_json", MIX_ADDR, ts_ns,
           name=b'a"b\\c\x08d\x0ce\nf\rg\th\x00i\x01j\x1fk\x7fl', initial_cap=0),
        mk("extra_json_utf8_multibyte", "extra_json", MIX_ADDR, None,
           name="αβγ-日本語-🚀".encode("utf-8"), initial_cap=0),
        mk("extra_json_nested_2_tight", "extra_json", MIX_ADDR, ts_us,
           name=b"nested", indent=b"  ", current_indent=2, prefix=b"[", initial_cap=123),
        mk("extra_json_nested_empty_indent", "extra_json", MIX_ADDR, ts_y0,
           name=b"flat", indent=b"", current_indent=2, initial_cap=0),
        mk("extra_json_extreme_min_32b_ts", "extra_json", MIX_ADDR, ts_min_32b, name=b"min", initial_cap=0),
        mk("extra_json_extreme_max_yr_ts", "extra_json", MIX_ADDR, ts_max_yr, name=b"max", initial_cap=0),
        mk("extra_json_panic_indent_overflow", "extra_json", MIX_ADDR, None, name=b"x", current_indent=U64_MAX),
        mk("extra_json_panic_invalid_packed_date", "extra_json", MIX_ADDR, ts_bad_of, name=b"x"),
        mk("extra_json_panic_hour_overflow", "extra_json", MIX_ADDR, ts_bad_hour, name=b"x"),

        # --- 0x3be94c0: ExtraAgent MessagePack map & array (19 vectors) ---
        # Map mode (+0x1b = 1): all 4 field combinations
        mk("extra_rmp_map_none_empty", "extra_rmp", ZERO_ADDR, None, name=b"", struct_map=True, initial_cap=0),
        mk("extra_rmp_map_some_empty", "extra_rmp", MIX_ADDR, ts_plain, name=b"", struct_map=True, initial_cap=0),
        mk("extra_rmp_map_none_named", "extra_rmp", LOW_NIBBLE_ADDR, None, name=b"bot", struct_map=True, initial_cap=1),
        mk("extra_rmp_map_some_named", "extra_rmp", FF_ADDR, ts_leap_ms, name=b"bot", struct_map=True, initial_cap=2),
        # Array mode (+0x1b = 0): all 4 field combinations
        mk("extra_rmp_arr_none_empty", "extra_rmp", ZERO_ADDR, None, name=b"", struct_map=False, initial_cap=0),
        mk("extra_rmp_arr_some_empty", "extra_rmp", MIX_ADDR, ts_plain, name=b"", struct_map=False, initial_cap=0),
        mk("extra_rmp_arr_none_named", "extra_rmp", LOW_NIBBLE_ADDR, None, name=b"bot", struct_map=False, initial_cap=0),
        mk("extra_rmp_arr_some_named", "extra_rmp", FF_ADDR, ts_leap_ms, name=b"bot", struct_map=False, initial_cap=0),
        # MessagePack string length boundaries: 31 (fixstr), 32 (str8), 255 (str8), 256 (str16), 65536 (str32)
        mk("extra_rmp_map_name_31_fixstr", "extra_rmp", MIX_ADDR, None, name=b"a", name_repeat=31, struct_map=True, initial_cap=0),
        mk("extra_rmp_map_name_32_str8", "extra_rmp", MIX_ADDR, None, name=b"b", name_repeat=32, struct_map=True, initial_cap=0),
        mk("extra_rmp_arr_name_255_str8", "extra_rmp", MIX_ADDR, None, name=b"c", name_repeat=255, struct_map=False, initial_cap=0),
        mk("extra_rmp_map_name_256_str16", "extra_rmp", MIX_ADDR, ts_us, name=b"d", name_repeat=256, struct_map=True, initial_cap=0),
        mk("extra_rmp_arr_name_65536_str32", "extra_rmp", MIX_ADDR, None, name=b"A", name_repeat=65536, struct_map=False, initial_cap=0),
        # Timestamp string length crossing fixstr (31 B) -> str8 (32 B), plus leap second + UTF-8 name + prefix
        mk("extra_rmp_map_ts_31b_fixstr", "extra_rmp", MIX_ADDR, ts_max_31b, name=b"k", struct_map=True, initial_cap=0),
        mk("extra_rmp_map_ts_32b_str8", "extra_rmp", MIX_ADDR, ts_min_32b, name=b"k", struct_map=True, initial_cap=0),
        mk("extra_rmp_arr_leap_second_ns", "extra_rmp", MIX_ADDR, ts_leapsec_ns,
           name="é🚀".encode("utf-8"), struct_map=False, prefix=b"\x91", initial_cap=1),
        mk("extra_rmp_map_tight_cap_one_each", "extra_rmp", MIX_ADDR, ts_neg1,
           name=b"x", struct_map=True, prefix=b"\x81\xa1z", initial_cap=3),
        # Error / panic boundaries
        mk("extra_rmp_panic_invalid_packed_date", "extra_rmp", MIX_ADDR, ts_bad_of, name=b"x", struct_map=True),
        mk("extra_rmp_panic_hour_overflow", "extra_rmp", MIX_ADDR, ts_bad_hour, name=b"x", struct_map=False),
    ]
    return cases


def verify_static(image):
    # 1. Exact .eh_frame FDE bounds + linear decode check.
    insn_counts = {}
    for entry, (start, end, name) in DECODED_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)
    got_pad = image.exact_fde(FN_FMT_PAD_INTEGRAL)
    require(got_pad == ALL_FDES[FN_FMT_PAD_INTEGRAL][:2], "FDE mismatch for fmt_pad_integral: %r" % (got_pad,))

    # 2. Cross-check ALL FDE bounds against GNU readelf --debug-dump=frames when available.
    readelf_checked = 0
    if shutil.which("readelf") is not None:
        out = subprocess.check_output(
            ["readelf", "--debug-dump=frames", str(x.BINARY)],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        fde_re = re.compile(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)")
        readelf_fdes = {}
        for m in fde_re.finditer(out):
            s_va = int(m.group(1), 16)
            e_va = int(m.group(2), 16)
            readelf_fdes[s_va] = max(readelf_fdes.get(s_va, 0), e_va)
        for entry, (start, end, name) in ALL_FDES.items():
            require(
                readelf_fdes.get(start) == end,
                "GNU readelf FDE mismatch for %s (%#x): expected %#x, got %r"
                % (name, start, end, readelf_fdes.get(start)),
            )
            readelf_checked += 1

    # 3. Pinned R_X86_64_RELATIVE slots.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    # 4. Pinned rodata constants.
    for va, expected in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected))
        require(got == expected, "rodata %#x: expected %r, got %r" % (va, expected, got))

    # 5. Pinned panic Location records.
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, "Location %#x: expected %r, got %r" % (loc_va, expected_loc, got_loc))

    # 6. Scan entire .text for direct E8 callers of all 3 serializers.
    text_va, text = image.text_bytes()
    callers = {FN_MAIN_JSON: [], FN_EXTRA_JSON: [], FN_EXTRA_RMP: []}
    pos = 0
    while True:
        idx = text.find(b"\xe8", pos)
        if idx == -1:
            break
        if idx + 5 <= len(text):
            rel32 = struct.unpack_from("<i", text, idx + 1)[0]
            va = text_va + idx
            dst = va + 5 + rel32
            if dst in callers:
                callers[dst].append((va, image.fde(va)))
        pos = idx + 1
    require(callers[FN_MAIN_JSON] == [(0x4660F4D, (0x4660C20, 0x46612D7))],
            "direct callers of 0x3be9170 changed: %r" % (callers[FN_MAIN_JSON],))
    require(callers[FN_EXTRA_JSON] == [(0x4666D9F, (0x46668F0, 0x46672D4))],
            "direct callers of 0x3be99b0 changed: %r" % (callers[FN_EXTRA_JSON],))
    require(
        callers[FN_EXTRA_RMP] == [
            (0x415C73E, (0x415C1D0, 0x415D037)),
            (0x415C8FE, (0x415C1D0, 0x415D037)),
            (0x415C998, (0x415C1D0, 0x415D037)),
            (0x415C9CD, (0x415C1D0, 0x415D037)),
            (0x415CBCD, (0x415C1D0, 0x415D037)),
        ],
        "direct callers of 0x3be94c0 changed: %r" % (callers[FN_EXTRA_RMP],),
    )

    # 7. Verify every surgical ELF mutant against exact ELF bytes AND GNU objdump.
    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant insn bytes mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if shutil.which("objdump") is not None:
            out = subprocess.check_output(
                [
                    "objdump", "-d", "-Mintel", "--insn-width=16",
                    "--start-address=%#x" % insn_va,
                    "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                    str(x.BINARY),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            prefix = "%x:" % insn_va
            matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
            require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x" % insn_va)
            hex_tokens = " ".join("%02x" % b for b in expected_bytes)
            require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))

    return insn_counts, readelf_checked


def run_rust_mutants():
    """Run all surgical Rust mutants in an isolated temp dir (never touching the worktree)."""
    with tempfile.TemporaryDirectory(prefix="re010-agent-wire-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "l1-shared":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_crate = tmp_src / "l1-shared"
        shutil.copytree(
            ROOT / "src" / "l1-shared",
            dst_crate,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_crate / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--test", "agent_wire_emulation_115",
                    "--target-dir", str(target_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        base_rc, base_out = run_cargo()
        require(base_rc == 0 and "test result: ok." in base_out,
                "unmutated isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out))

        src_file = dst_crate / "src" / "agent_wire.rs"
        original = src_file.read_text(encoding="utf-8")
        killed = []
        for name, target, replacement in RUST_MUTANTS:
            count = original.count(target)
            require(count == 1, "Rust mutant %s target matched %d times (expected 1)" % (name, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            src_file.write_text(original.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                src_file.write_text(original, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)
        return killed


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, readelf_checked = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify 100% reachable-instruction coverage across all 3 target serializers:
    # Unvisited instructions are strictly dead error/unreachable/underflow blocks.
    dead_sets = {
        FN_MAIN_JSON: (
            {0x3BE9355, 0x3BE935E, 0x3BE9363, 0x3BE9365, 0x3BE9367, 0x3BE936D}  # KeyMustBeAString
            | {0x3BE9399, 0x3BE93A0, 0x3BE93A7, 0x3BE93AC}                      # unreachable!()
            | {0x3BE9428, 0x3BE942F}                                            # indent underflow
        ),
        FN_EXTRA_JSON: (
            {0x3BE9BA7, 0x3BE9BB0, 0x3BE9BB5, 0x3BE9BB7, 0x3BE9BB9, 0x3BE9BBF}  # KeyMustBeAString
            | {0x3BE9C19, 0x3BE9C20, 0x3BE9C27, 0x3BE9C2C}                      # unreachable!()
            | {0x3BE9CA8, 0x3BE9CAF}                                            # indent underflow
        ),
        FN_EXTRA_RMP: (
            {0x3BE9518, 0x3BE951D, 0x3BE9520, 0x3BE9524, 0x3BE9528}             # Vec write Err (hdr)
            | {0x3BE968C, 0x3BE968F, 0x3BE9693, 0x3BE9697}                      # Vec write Err (str)
            | {0x3BE9699, 0x3BE969E, 0x3BE96A2, 0x3BE96A7}                      # Vec write Err (time)
        ),
    }
    for fn, expected_dead in dead_sets.items():
        s_va, e_va, fn_name = DECODED_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        require(
            unvisited == expected_dead,
            "unexpected unvisited instructions in %#x (%s): %s"
            % (fn, fn_name, [hex(v) for v in sorted(unvisited)]),
        )

    # OUT/heap/stack poison-independence check across ALL vectors (0x00 and 0xCC vs default 0xA5).
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], poison_byte=poison)
            require(
                got == row["expected"],
                "poison 0x%02x changed result on %s" % (poison, row["case"]["id"]),
            )

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: every mutant must alter at least one vector outcome.
    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError, SystemExit) as exc:
                got = {"status": "fault", "error": type(exc).__name__}
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic verification report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (readelf_verified=%d/%d)"
          % (len(ALL_FDES), len(ALL_FDES), readelf_checked, len(ALL_FDES)))
    print("direct_callers: 0x3be9170=[0x4660f4d@0x4660c20], 0x3be99b0=[0x4666d9f@0x46668f0], "
          "0x3be94c0=[0x415c73e,0x415c8fe,0x415c998,0x415c9cd,0x415cbcd@0x415c1d0]")
    print("relative_slots: %d/%d verified; rodata: %d/%d verified; locations: %d/%d verified"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS),
             len(PINNED_RODATA), len(PINNED_RODATA),
             len(PINNED_LOCATIONS), len(PINNED_LOCATIONS)))
    print("vectors: %d (%d main_json, %d extra_json, %d extra_rmp), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["case"]["kind"] == "main_json"),
             sum(1 for r in results if r["case"]["kind"] == "extra_json"),
             sum(1 for r in results if r["case"]["kind"] == "extra_rmp"),
             total_steps,
             vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry, (start, end, name) in DECODED_FDES.items():
        hit = sum(1 for va in seen_all if start <= va < end)
        print("coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    pad_s, pad_e, pad_name = ALL_FDES[FN_FMT_PAD_INTEGRAL]
    pad_hit = sum(1 for va in seen_all if pad_s <= va < pad_e)
    print("coverage: %#x %s %d insns executed (%d B)" % (FN_FMT_PAD_INTEGRAL, pad_name, pad_hit, pad_e - pad_s))
    print("elf_mutants: %d/%d KILLED" % (len(elf_killed), len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
