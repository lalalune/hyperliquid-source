#!/usr/bin/env python3
"""RE-008 #3928: run node #115 deadline 0x3d66200 on non-integer profile-clock seconds; identify its last two callers.

Offline and static. The ELF is read and authenticated. tools/x86_115.py interprets 0x3d66200 with all four
callees running: f64 -> Duration 0x15ed960 (with its round helper 0x63efe40 on the microsecond fallback),
NaiveTime::overflowing_add_signed 0x162a9a0 and NaiveDate::add_days 0x16290d0. Nothing is stubbed and the binary is
never executed. The one instruction the shared decoder lacks, `shld rdi,rax,cl` (48 0f a5 c7) at 0x15eda7e, is
decoded locally (see decode_local) and executed by the shared Machine's shld/shrd code.

The script re-derives every claim in README.md and records.json:
  * FDE extents, relative slots, constants and exponent boundaries of the deadline and converter;
  * the rel32 caller sets of the two TokenDelegate front ends 0x55f3d50/0x55f4020 and their wrappers, the rip
    references to slots 0x64e7e88 and 0x64ebc48, and a relocation-normalised comparison of 0x55f3d50 with
    TokenDelegate 0x2c68bb0 (and of the callee pairs that differ);
  * byte witnesses for 0x55f4020's deadline path, its +0xb70 field shift and its event call;
  * the converter's (secs, nanos) and the deadline for every case, decoded from chrono's packed date;
  * instruction coverage, seven target controls that must each change a result, and a digest control;
  * that src/node115-staking/tests/profile_clock_deadline_115.rs is exactly the rendering of these results,
    test code included, so an edit anywhere in it fails the check.

    python3 research/work-items/RE-008-node115-profile-clock-deadline-execution/verify.py          # check (~5 s)
    python3 research/work-items/RE-008-node115-profile-clock-deadline-execution/verify.py --write  # regenerate
    python3 research/work-items/RE-008-node115-profile-clock-deadline-execution/verify.py --cargo  # + Rust test
"""

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys

import capstone
import numpy as np
from capstone import x86_const as X86

PACKET = pathlib.Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402
from x86_115 import HEAP_BASE, RDI, RDX, RSI, SHA256, EvidenceError, Halt, Machine, load_image  # noqa: E402

DEADLINE, CONVERT, ROUND = 0x3D66200, 0x15ED960, 0x63EFE40
FUNCTIONS = {  # start: (end, role)
    0x3D66200: (0x3D6631E, "deadline: packed date + f64 seconds, NaiveDateTime::MAX on failure"),
    0x15ED960: (0x15EDB81, "f64 seconds -> (secs, nanos): exact path, microsecond fallback"),
    0x63EFE40: (0x63EFEB1, "round half away from zero, fallback only"),
    0x162A9A0: (0x162AB02, "chrono NaiveTime::overflowing_add_signed"),
    0x16290D0: (0x16292FC, "chrono NaiveDate::add_days"),
    0x3C3D480: (0x3C3F412, "profile clocks; deadline calls at 0x3c3eb71 (+0x348) and 0x3c3ebe4 (+0x340)"),
    0x2C68BB0: (0x2C68E80, "TokenDelegate front end, central switch"),
    0x55F3D50: (0x55F4020, "TokenDelegate front end, timed switch 0x55f99b0"),
    0x55F4020: (0x55F439D, "TokenDelegate front end, timed switch 0x55faa80"),
    0x243C970: (0x243CA3F, "set search called by 0x2c68bb0"),
    0x51D19B0: (0x51D1A7F, "set search called by 0x55f3d50 and 0x55f4020"),
    0x2C94F00: (0x2C9524A, "drop of the pre-built 0x10a record, 0x2c68bb0"),
    0x5630000: (0x563034A, "drop of the pre-built 0x10a record, 0x55f3d50 and 0x55f4020"),
    0x51FC5D0: (0x51FC74A, "delegation event recorder, called only by 0x55f4020"),
    0x532F800: (0x532F8BA, "timed switch token_delegate wrapper"),
    0x532F8C0: (0x532F97A, "twin timed switch token_delegate wrapper"),
    0x55F99B0: (0x55FAA79, "timed inner switch (RE-010-node115-dispatch-switches)"),
    0x55FAA80: (0x55FBB49, "twin timed inner switch, state type A"),
    0x5543AC0: (0x5544289, "gated body calling 0x55f3d50"),
    0x5513620: (0x5513DE9, "twin gated body calling 0x55f4020"),
    0x560FA10: (0x560FF75, "timed switch cvalidator body"),
    0x560FF80: (0x56104FD, "twin timed switch cvalidator body"),
    0x55FBB50: (0x55FBC6D, "delegate wrapper called by 0x560fa10; calls slot 0x64e7e70 at 0x55fbbf5"),
}
SLOTS = {0x64E7E88: 0x3D66200, 0x64E0F70: 0x15ED960, 0x64E1890: 0x63EFE40, 0x64E0F78: 0x162A9A0,
         0x64E0AA0: 0x16290D0, 0x64EBC48: 0x51FC5D0, 0x64E7E70: 0x3C34FD0, 0x64E7E78: 0x3C3A0B0,
         0x64E7E80: 0x46F40B0}
CONSTANTS = {  # address: (binary64 bits, role)
    0x4599A0: (0x412E848000000000, "1e6, fallback scale (0x15ed96f)"),
    0x459090: (0x43F0000000000000, "2^64, fallback clamp (0x15ed9b1, 0x15ed9c3)"),
    0x458D58: (0x43EFFFFFFFFFFFFF, "largest binary64 below 2^64, u64 saturation (0x15eda00)"),
    0x459360: (0x43E0000000000000, "2^63, u64 conversion (0x15ed9df)"),
    0x450E60: (0x3FDFFFFFFFFFFFFF, "0.49999999999999994, round (0x63efe50)"),
    0x4559C0: (0x8000000000000000, "sign mask, round (0x63efe44)"),
    0x459058: (0x417E187E00000000, "31557600.0, TokenDelegate year"),
}
MAX_AT, MAX_WORDS, MAX_DAYS = 0x4679D0, (0x7FFFD6DE, 86_399, 999_999_999), 95_745_399
WITNESSES = {  # va: (bytes, capstone text)
    # 0x15ed960: sign split, exponent boundaries (biased 992, 1023, 1075, 1087), the local shld
    0x15ED964: ("660f2ec8", "ucomisd xmm1, xmm0"),
    0x15ED968: ("0f86cb000000", "jbe 0x15eda39"),
    0x15EDA4D: ("81f9e0030000", "cmp ecx, 0x3e0"),
    0x15EDA71: ("81ffff030000", "cmp edi, 0x3ff"),
    0x15EDAE7: ("81ff33040000", "cmp edi, 0x433"),
    0x15EDB6E: ("81ff3f040000", "cmp edi, 0x43f"),
    0x15EDB74: ("0f83f4fdffff", "jae 0x15ed96e"),
    0x15EDA7E: ("480fa5c7", "shld rdi, rax, cl"),
    0x15ED977: ("ff15133fef04", "call qword ptr [rip + 0x4ef3f13]"),
    # 0x3d66200: nanosecond total capped at i64::MAX before the split
    0x3D66235: ("48b8ffffffffffffff7f", "movabs rax, 0x7fffffffffffffff"),
    0x3D66242: ("480f43c8", "cmovae rcx, rax"),
    0x3D66249: ("480f45c8", "cmovne rcx, rax"),
    # 0x3c3d480: local clock (+0x348), then global clock (+0x340) on the last change at +0x350..+0x35c, read with no
    # presence test; each rejects when the deadline is later (signed date, unsigned seconds, unsigned nanos)
    0x3C3EB5C: ("f30f7e8048030000", "movq xmm0, qword ptr [rax + 0x348]"),
    0x3C3EB81: ("399c24e0000000", "cmp dword ptr [rsp + 0xe0], ebx"),
    0x3C3EB88: ("0f9fc0", "setg al"),
    0x3C3EB8B: ("0f85bf040000", "jne 0x3c3f050"),
    0x3C3EB98: ("3b4104", "cmp eax, dword ptr [rcx + 4]"),
    0x3C3EB9B: ("0f97c0", "seta al"),
    0x3C3EBAB: ("3b4108", "cmp eax, dword ptr [rcx + 8]"),
    0x3C3EBAE: ("0f87a4040000", "ja 0x3c3f058"),
    0x3C3EBB9: ("8b8158030000", "mov eax, dword ptr [rcx + 0x358]"),
    0x3C3EBC3: ("488b8150030000", "mov rax, qword ptr [rcx + 0x350]"),
    0x3C3EBCF: ("f30f7e8140030000", "movq xmm0, qword ptr [rcx + 0x340]"),
    0x3C3EBEA: ("399c24e0000000", "cmp dword ptr [rsp + 0xe0], ebx"),
    0x3C3EBF1: ("0f9fc0", "setg al"),
    0x3C3EC09: ("3b4104", "cmp eax, dword ptr [rcx + 4]"),
    0x3C3EC24: ("3b4108", "cmp eax, dword ptr [rcx + 8]"),
    0x3C3EC2C: ("0f8751040000", "ja 0x3c3f083"),
    0x3C3F050: ("84c0", "test al, al"),
    0x3C3F052: ("0f845cfbffff", "je 0x3c3ebb4"),
    0x3C3F058: ("66b93501", "mov cx, 0x135"),
    0x3C3F083: ("66b93601", "mov cx, 0x136"),
    # 0x55f4020: entry checks, +0xb70 fields, year deadline, comparison, event call on the 0x1a2 path
    0x55F4037: ("8b8680000000", "mov eax, dword ptr [rsi + 0x80]"),
    0x55F404B: ("83f801", "cmp eax, 1"),
    0x55F40DC: ("498db6f8180000", "lea rsi, [r14 + 0x18f8]"),
    0x55F40E3: ("410fb6960a170000", "movzx edx, byte ptr [r14 + 0x170a]"),
    0x55F42D3: ("498b86001c0000", "mov rax, qword ptr [r14 + 0x1c00]"),
    0x55F4165: ("66817c2430a201", "cmp word ptr [rsp + 0x30], 0x1a2"),
    0x55F416C: ("0f8593000000", "jne 0x55f4205"),
    0x55F41E6: ("4981c6c0070000", "add r14, 0x7c0"),
    0x55F41F8: ("ff154a7aef00", "call qword ptr [rip + 0xef7a4a]"),
    0x55F4355: ("f30f7e05fb4ce6fa", "movq xmm0, qword ptr [rip - 0x519b305]"),
    0x55F435D: ("ff15253bef00", "call qword ptr [rip + 0xef3b25]"),
    0x55F4367: ("413b4660", "cmp eax, dword ptr [r14 + 0x60]"),
    0x55F4374: ("413b4664", "cmp eax, dword ptr [r14 + 0x64]"),
    0x55F4381: ("39442438", "cmp dword ptr [rsp + 0x38], eax"),
    0x55F4385: ("0f822bfdffff", "jb 0x55f40b6"),
    # the counterparts in 0x2c68bb0
    0x2C68C5A: ("498db5880d0000", "lea rsi, [r13 + 0xd88]"),
    0x2C68C61: ("410fb6959a0b0000", "movzx edx, byte ptr [r13 + 0xb9a]"),
    0x2C68DBB: ("498b8590100000", "mov rax, qword ptr [r13 + 0x1090]"),
    # cvalidator bodies: the twin delegates through 0x55f4020 with raw undelegate byte 0, which 0x55f4020 sends to
    # mode 2 before the user == validator test that leads to the deadline; 0x560fa10 calls 0x55fbb50 -> 0x3c34fd0
    0x561044C: ("4531c9", "xor r9d, r9d"),
    0x561044F: ("e8cc3bfeff", "call 0x55f4020"),
    0x55F4074: ("4084ed", "test bpl, bpl"),
    0x55F407B: ("7453", "je 0x55f40d0"),
    0x55F40D0: ("b902000000", "mov ecx, 2"),
    0x55F40D5: ("eb05", "jmp 0x55f40dc"),
    0x560FEC7: ("e884bcfeff", "call 0x55fbb50"),
    0x55FBBF5: ("ff1575c2ee00", "call qword ptr [rip + 0xeec275]"),
}
CALLERS = {  # complete rel32 call sets (E8 scan confirmed on decoded boundaries)
    0x55F3D50: [0x532F840, 0x5544114],
    0x55F4020: [0x532F900, 0x5513C74, 0x561044F],
    0x532F800: [0x55F9DB1],
    0x532F8C0: [0x55FAE81],
    0x5543AC0: [0x54A3CD2],
    0x5513620: [0x54A3262],
    0x560FA10: [0x5549811, 0x55FA1DB],
    0x560FF80: [0x55040A1, 0x55FB2AB],
    0x51D19B0: [0x4D911E7, 0x4D918C7, 0x55F3F51, 0x55F42C9],
    0x51FC5D0: [],
}
SLOT_SITES = {  # complete rip-relative operand sets
    0x64E7E88: [0x2C68E40, 0x3C3CE4D, 0x3C3EB71, 0x3C3EBE4, 0x55F3FE0, 0x55F435D],
    0x64EBC48: [0x55F41F8],
}
# Switch offsets: arm 34 (token_delegate) and arm 17 (cvalidator) of RE-010-node115-dispatch-switches' timed table.
SWITCH_CALLS = {(0x55F99B0, 0x401): 0x532F800, (0x55FAA80, 0x401): 0x532F8C0,
                (0x55F99B0, 0x82B): 0x560FA10, (0x55FAA80, 0x82B): 0x560FF80}
# Relocation-normalised comparisons: (a, b, expected differing pairs (va in a, target in a, target in b)).
TWINS = [
    (0x55F3D50, 0x2C68BB0, [(0x55F3D8A, 0x5630000, 0x2C94F00), (0x55F3F51, 0x51D19B0, 0x243C970)]),
    (0x51D19B0, 0x243C970, []),
    (0x532F800, 0x532F8C0, [(0x532F840, 0x55F3D50, 0x55F4020)]),
]
RUST_TEST = ROOT / "src" / "node115-staking" / "tests" / "profile_clock_deadline_115.rs"
RECORDS = PACKET / "records.json"
IN, OUT = HEAP_BASE + 0x100, HEAP_BASE + 0x200
BILLION = 1_000_000_000
I64_MAX = (1 << 63) - 1


def require(condition, text):
    if not condition:
        raise SystemExit("verify failed: " + text)


def f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def bits64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


# ----- the one locally decoded form -----

SHARED_DECODE = x86_115.decode
LOCAL_SITES = {}


def decode_local(read, va):
    """Shared decoder first; `shld r/m64, r64, cl` (48 0f a5) is re-decoded as the 0f ad form and renamed."""
    try:
        return SHARED_DECODE(read, va)
    except EvidenceError:
        raw = bytes(read(va, 16))
    if raw[:3] != b"\x48\x0f\xa5":
        raise EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    substitute = raw[:2] + b"\xad" + raw[3:]
    row = SHARED_DECODE(lambda at, count: substitute[at - va:at - va + count], va)
    require(row.op == "shrd" and row.target is None, "shld by cl at %#x" % va)
    row.op = "shld"
    LOCAL_SITES["%#x" % va] = {"bytes": raw[:row.size].hex(), "op": row.op, "a": repr(row.a), "b": repr(row.b)}
    return row


x86_115.decode = decode_local


# ----- chrono 0.4.38 packed dates (year << 13 | ordinal << 4 | flags) -----

def days_before(year):
    y = year - 1
    return y * 365 + y // 4 - y // 100 + y // 400


def is_leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def flags(year):
    weekday = (days_before(year) - 1) % 7
    return (0 if is_leap(year) else 1) << 3 | (weekday or 7)


def encode(days):
    year = (days - 1) * 400 // 146_097 + 1
    while days_before(year) >= days:
        year -= 1
    while days_before(year + 1) < days:
        year += 1
    return (year << 13 | (days - days_before(year)) << 4 | flags(year)) & 0xFFFFFFFF


def decode_date(word):
    value = word - (1 << 32) if word & 0x80000000 else word
    year, ordinal = value >> 13, value >> 4 & 0x1FF
    require(value & 0xF == flags(year) and 1 <= ordinal <= 365 + is_leap(year), "output date %#x" % word)
    return days_before(year) + ordinal


MIN_DAYS = days_before(-262_143) + 1


# ----- cases -----

def largest_finite_micros():
    value = sys.float_info.max / 1e6
    while math.isfinite(math.nextafter(value, math.inf) * 1e6):
        value = math.nextafter(value, math.inf)
    while not math.isfinite(value * 1e6):
        value = math.nextafter(value, 0.0)
    return value


LARGEST = largest_finite_micros()
NAMED_X = [
    ("half", bits64(0.5)), ("quarter", bits64(0.25)), ("three_quarters", bits64(0.75)),
    ("one_and_a_quarter", bits64(1.25)), ("tenth", bits64(0.1)), ("hour_and_0_3", bits64(3600.3)),
    ("tie_1_over_1024", bits64(1 / 1024)), ("tie_3_over_1024", bits64(3 / 1024)),
    ("tie_1_plus_1_over_1024", bits64(1 + 1 / 1024)), ("tie_1_plus_3_over_1024", bits64(1 + 3 / 1024)),
    ("rounds_up_to_one_second", bits64(0.9999999999)), ("rounds_up_to_two_seconds", bits64(1.9999999999)),
    ("two_pow_minus_31", bits64(2.0 ** -31)), ("below_two_pow_minus_31", bits64(math.nextafter(2.0 ** -31, 0.0))),
    ("seven_tenths_ns", bits64(7e-10)), ("two_pow_minus_30", bits64(2.0 ** -30)), ("one_ns", bits64(1e-9)),
    ("tenth_ns", bits64(1e-10)), ("min_subnormal", 1), ("negative_zero", 0x8000000000000000),
    ("negative_one", bits64(-1.0)), ("negative_tenth", bits64(-0.1)), ("negative_min_subnormal", 0x8000000000000001),
    ("negative_huge", bits64(-1e300)), ("positive_infinity", 0x7FF0000000000000),
    ("negative_infinity", 0xFFF0000000000000), ("quiet_nan", 0x7FF8000000000000),
    ("negative_quiet_nan", 0xFFF8000000000000), ("signalling_nan", 0x7FF0000000000001),
    ("two_pow_64", bits64(2.0 ** 64)), ("below_two_pow_64", bits64(math.nextafter(2.0 ** 64, 0.0))),
    ("two_pow_63", bits64(2.0 ** 63)), ("two_pow_52_minus_half", bits64(2.0 ** 52 - 0.5)),
    ("two_pow_52_plus_two", bits64(2.0 ** 52 + 2)), ("e300", bits64(1e300)),
    ("largest_finite_micros", bits64(LARGEST)), ("smallest_infinite_micros", bits64(math.nextafter(LARGEST, math.inf))),
    ("f64_max", bits64(sys.float_info.max)), ("nanos_cap", bits64(9223372036.854775807)),
    ("below_nanos_cap", bits64(math.nextafter(9223372036.854775807, 0.0))),
    ("year_plus_half", bits64(31557600.5)), ("unjail_plus_one_ns", bits64(300.000000001)),
    ("day_minus_half_ns", bits64(86399.9999999995)),
]
NAMED_STARTS = [("late", days_before(2025) + 180, 86_399, 999_999_999),  # 2025-06-29 23:59:59.999999999
                ("leap", days_before(2017), 86_399, 1_500_000_000)]       # 2016-12-31 23:59:60.5


def stream(label):
    counter = 0
    while True:
        block = hashlib.sha256(b"RE-008 #3928 profile clock deadline 115|%s|%d" % (label.encode(), counter)).digest()
        counter += 1
        for at in range(0, 32, 8):
            yield int.from_bytes(block[at:at + 8], "little")


def random_x(words):
    kind = next(words) % 8
    if kind == 0:  # below one second: biased exponent 988..1022
        value = (1 + (next(words) >> 12) / 2 ** 52) * 2.0 ** (-35 + next(words) % 35)
    elif kind == 1:  # fractional: 1 <= x < 2^52
        value = (1 + (next(words) >> 12) / 2 ** 52) * 2.0 ** (next(words) % 52)
    elif kind == 2:  # integral: 2^52 <= x < 2^64
        value = (1 + (next(words) >> 12) / 2 ** 52) * 2.0 ** (52 + next(words) % 12)
    elif kind == 3:  # nanosecond ties: whole + odd/1024
        value = next(words) % (1 << (next(words) % 34)) + (2 * (next(words) % 512) + 1) / 1024
    elif kind == 4:  # any 64-bit pattern
        return "bits", next(words)
    elif kind == 5:  # around the i64 nanosecond cap
        value = 9223372036.854775807 + (next(words) % 4001 - 2000) * 1e-6
    elif kind == 6:  # just below a whole second
        value = next(words) % (1 << 20) + 1 - (next(words) % 1000 + 1) * 1e-12
    else:  # decimal configuration values
        places = 1 + next(words) % 9
        value = next(words) % 10 ** (places + 6) / 10 ** places
    return ("below_one", "fraction", "integral", "tie", "bits", "cap", "near_whole", "decimal")[kind], bits64(value)


def random_start(words):
    region = next(words) % 4
    if region == 0:
        days = days_before(2015) + 1 + next(words) % (days_before(2035) - days_before(2015))
    elif region == 1:  # within 120,000 days of NaiveDate::MAX; the i64 cap spans 106,751 days
        days = MAX_DAYS - next(words) % 120_000
    elif region == 2:
        days = MIN_DAYS + next(words) % (MAX_DAYS - MIN_DAYS + 1)
    else:
        days = next(words) % 2001 - 1000
    secs = next(words) % 86_400
    kind = next(words) % 4
    frac = (next(words) % BILLION, 0, 999_999_999, None)[kind]
    if frac is None:  # chrono keeps a leap second only in the 59th second of a minute
        secs, frac = secs - secs % 60 + 59, BILLION + next(words) % BILLION
    return days, secs, frac


def cases():
    out = []
    for name, xbits in NAMED_X:
        for label, days, secs, frac in NAMED_STARTS:
            out.append({"name": "%s_%s" % (name, label), "class": "named", "x": xbits, "days": days, "secs": secs,
                        "frac": frac})
    words = stream("random")
    for index in range(330):
        kind, xbits = random_x(words)
        days, secs, frac = random_start(words)
        out.append({"name": "random_%03d_%s" % (index, kind), "class": kind, "x": xbits, "days": days,
                    "secs": secs, "frac": frac})
    return out


def x_path(xbits):
    """The 0x15ed960 path selected by the sign test at 0x15ed968 and the exponent tests (biased exponent)."""
    exponent = xbits >> 52 & 0x7FF
    value = f64(xbits)
    if value < 0.0 or exponent >= 0x43F:
        return "fallback"
    return "zero" if exponent < 0x3E0 else "below_one" if exponent < 0x3FF else \
        "fraction" if exponent < 0x433 else "integral"


# ----- interpretation -----

class Harness:
    def __init__(self, image, patches=None, data=None):
        machine = Machine(image, patches)
        machine.real = frozenset((CONVERT, ROUND, 0x162A9A0, 0x16290D0))
        relative = image.relative()
        for slot in (0x64E0F70, 0x64E1890, 0x64E0F78, 0x64E0AA0):
            machine.memory.statics[slot] = relative[slot]
        for address, value in (data or {}).items():
            machine.memory.statics[address] = value
        self.machine = machine

    def convert(self, xbits):
        machine = self.machine
        machine.memory.reset(0x1000)
        machine.xmm[0] = xbits
        secs = machine.run(CONVERT, {})
        return secs, machine.regs[RDX] & 0xFFFFFFFF

    def deadline(self, case):
        machine = self.machine
        machine.memory.reset(0x1000)
        machine.memory.write(IN, 4, encode(case["days"]))
        machine.memory.write(IN + 4, 4, case["secs"])
        machine.memory.write(IN + 8, 4, case["frac"])
        machine.xmm[0] = case["x"]
        result = machine.run(DEADLINE, {RDI: OUT, RSI: IN})
        require(result == OUT, "0x3d66200 did not return its output pointer")
        return (decode_date(machine.memory.read(OUT, 4)), machine.memory.read(OUT + 4, 4),
                machine.memory.read(OUT + 8, 4))


def interpret(image, patches=None, data=None, stop_on_difference=None):
    harness = Harness(image, patches, data)
    results = []
    for case in cases():
        try:
            outcome = (harness.convert(case["x"]), harness.deadline(case))
        except (Halt, EvidenceError, SystemExit) as error:
            outcome = "halt: %s" % error
        results.append(outcome)
        if stop_on_difference is not None and outcome != stop_on_difference[len(results) - 1]:
            break
    return results, harness


# ----- static facts -----

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def disassemble(image, start):
    end = image.fde_ends[start]
    rows, va = [], start
    for insn in MD.disasm(image.blob[image.offset(start):image.offset(end)], start):
        rows.append(insn)
        va = insn.address + insn.size
    require(va == end, "linear decode of %#x stops at %#x" % (start, va))
    return rows


def normalised(image, start, relative):
    """(masked bytes, target) per instruction: rel32 and rip displacements masked; targets resolved."""
    end = image.fde_ends[start]
    out = []
    for insn in disassemble(image, start):
        raw, target = bytearray(insn.bytes), None
        if insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL):
            operand = insn.operands[0]
            if operand.type == X86.X86_OP_IMM:
                raw[insn.imm_offset:insn.imm_offset + insn.imm_size] = bytes(insn.imm_size)
                target = ("local", operand.imm - start) if start <= operand.imm < end else ("call", operand.imm)
        for operand in insn.operands:
            if operand.type == X86.X86_OP_MEM and operand.mem.base == X86.X86_REG_RIP:
                address = insn.address + insn.size + operand.mem.disp
                raw[insn.disp_offset:insn.disp_offset + insn.disp_size] = bytes(insn.disp_size)
                target = ("slot", relative[address]) if address in relative else ("data", address)
        out.append((insn.address, bytes(raw), target))
    return out


def compare_twins(image, relative, first, second):
    a, b = normalised(image, first, relative), normalised(image, second, relative)
    require(len(a) == len(b), "%#x and %#x differ in instruction count" % (first, second))
    differing = []
    for (va, raw_a, target_a), (_, raw_b, target_b) in zip(a, b):
        require(raw_a == raw_b, "%#x: masked bytes differ from %#x" % (va, second))
        if target_a != target_b:
            require(target_a[0] == target_b[0] == "call", "%#x: non-call target differs" % va)
            differing.append((va, target_a[1], target_b[1]))
    return len(a), differing


def text_section(image):
    text = [section for section in image.sections if section["name"] == ".text"]
    require(len(text) == 1, ".text section")
    start, size = text[0]["address"], text[0]["size"]
    return start, np.frombuffer(image.blob[image.offset(start):image.offset(start) + size], dtype=np.uint8)


def rel32_calls(image, start, code, targets):
    positions = np.nonzero(code[:-4] == 0xE8)[0]
    rel = (code[positions + 1].astype(np.int64) | code[positions + 2].astype(np.int64) << 8
           | code[positions + 3].astype(np.int64) << 16 | code[positions + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    destination = start + positions + 5 + rel
    found = {target: [] for target in targets}
    boundaries = {}
    for target in targets:
        for position in positions[destination == target]:
            va = start + int(position)
            owner = max(s for s in image.starts if s <= va)
            if owner not in boundaries:
                boundaries[owner] = {insn.address for insn in disassemble(image, owner)}
            if va in boundaries[owner] and va < image.fde_ends[owner]:
                found[target].append(va)
    return found


def rip_references(start, code, slot):
    hits = []
    for phase in range(4):
        count = (len(code) - phase) // 4
        rel = code[phase:phase + 4 * count].view("<i4").astype(np.int64)
        at = start + phase + 4 * np.arange(count, dtype=np.int64)
        hits.extend(int(a) - 2 for a in at[at + 4 + rel == slot])
    return sorted(hits)


def static_facts(image):
    blob, relative = image.blob, image.relative()
    facts = {"functions": {}, "slots": {}, "constants": {}, "witnesses": {}, "callers": {}, "slot_sites": {},
             "switch_calls": {}, "twins": []}
    for start, (end, role) in FUNCTIONS.items():
        require(image.fde_ends.get(start) == end, "FDE extent of %#x" % start)
        facts["functions"]["%#x" % start] = {"end": "%#x" % end, "size": end - start, "role": role}
    for slot, target in SLOTS.items():
        require(relative.get(slot) == target, "slot %#x" % slot)
        facts["slots"]["%#x" % slot] = "%#x" % target
    for address, (bits, role) in CONSTANTS.items():
        require(int.from_bytes(blob[image.offset(address):image.offset(address) + 8], "little") == bits,
                "constant %#x" % address)
        facts["constants"]["%#x" % address] = {"bits": "%#018x" % bits, "value": repr(f64(bits)), "role": role}
    words = tuple(int.from_bytes(blob[image.offset(MAX_AT) + 4 * i:image.offset(MAX_AT) + 4 * i + 4], "little")
                  for i in range(3))
    require(words == MAX_WORDS and decode_date(MAX_WORDS[0]) == MAX_DAYS, "NaiveDateTime::MAX at 0x4679d0")
    for va, (raw, text) in WITNESSES.items():
        insn = next(MD.disasm(blob[image.offset(va):image.offset(va) + 16], va))
        require(insn.bytes.hex() == raw and "%s %s" % (insn.mnemonic, insn.op_str) == text, "witness %#x" % va)
        facts["witnesses"]["%#x" % va] = text
    start, code = text_section(image)
    found = rel32_calls(image, start, code, list(CALLERS))
    for target, expected in CALLERS.items():
        require(found[target] == expected, "rel32 callers of %#x: %s" % (target, [hex(v) for v in found[target]]))
        facts["callers"]["%#x" % target] = ["%#x" % v for v in expected]
    words_to = [slot for slot, target in relative.items() if target == 0x51FC5D0]
    require(words_to == [0x64EBC48], "RELATIVE words naming 0x51fc5d0: %s" % words_to)
    for slot, expected in SLOT_SITES.items():
        sites = rip_references(start, code, slot)
        require(sites == expected, "rip references to %#x: %s" % (slot, [hex(s) for s in sites]))
        for site in sites:
            require(blob[image.offset(site):image.offset(site) + 2] == b"\xff\x15", "call [rip] at %#x" % site)
        facts["slot_sites"]["%#x" % slot] = ["%#x" % s for s in sites]
    for (switch, offset), callee in SWITCH_CALLS.items():
        insn = next(MD.disasm(blob[image.offset(switch + offset):image.offset(switch + offset) + 5], switch + offset))
        require(insn.mnemonic == "call" and insn.operands[0].imm == callee, "switch call %#x+%#x" % (switch, offset))
        facts["switch_calls"]["%#x+%#x" % (switch, offset)] = "%#x" % callee
    for first, second, expected in TWINS:
        count, differing = compare_twins(image, relative, first, second)
        require(differing == expected, "twin %#x/%#x differences: %s" % (first, second, differing))
        facts["twins"].append({"a": "%#x" % first, "b": "%#x" % second, "instructions": count,
                               "differing_call_targets": [["%#x" % v for v in row] for row in differing]})
    return facts


# ----- controls -----

def jmp_patch(at, old_jcc, target):
    """Replace a 6-byte jcc at `at` by `jmp rel32` to the same target (5 bytes) plus one unreachable byte."""
    rel = target - (at + 5)
    new = bytes([0xE9]) + rel.to_bytes(4, "little", signed=True) + b"\x90"
    return {at + i: (old_jcc[i], new[i]) for i in range(6)}


CONTROLS = (  # name, code patches {address: (old, new)}, data overrides
    ("subsecond_round_up_disabled_0x15edab5", {0x15EDAB5: (0x79, 0xEB)}, None),
    ("fraction_round_up_disabled_0x15edb2e", {0x15EDB2E: (0x73, 0xEB)}, None),
    ("subnanosecond_threshold_0x3e1_0x15eda4f", {0x15EDA4F: (0xE0, 0xE1)}, None),
    ("negative_inputs_take_exact_path_0x15ed968",
     jmp_patch(0x15ED968, bytes.fromhex("0f86cb000000"), 0x15EDA39), None),
    ("fallback_clamp_2_pow_63_0x459090", None, {0x459090: 0x43E0000000000000}),
    ("nanosecond_cap_minus_one_0x3d66237", {0x3D66237: (0xFF, 0xFE)}, None),
    ("leap_branch_never_taken_0x162a9cf", {0x162A9CF: (0x7C, 0xEB)}, None),
)


def run_controls(image, results):
    table = cases()
    outcome = {}
    for name, patches, data in CONTROLS:
        for address, (old, _) in (patches or {}).items():
            require(image.blob[image.offset(address)] == old, "control site %#x" % address)
        code = {address: new for address, (_, new) in (patches or {}).items()}
        mutated, _ = interpret(image, code, data, stop_on_difference=results)
        index = len(mutated) - 1
        require(mutated[index] != results[index], "control %s changed no result" % name)
        outcome[name] = {"first_changed_case": table[index]["name"], "expected": str(results[index]),
                         "mutated": str(mutated[index])}
    blob = bytearray(image.blob)
    blob[image.offset(CONVERT + 0x10)] ^= 1
    require(hashlib.sha256(blob).hexdigest() != SHA256, "digest control")
    outcome["one_byte_image_change"] = "SHA-256 mismatch detected"
    return outcome


# ----- the Rust table -----

BEGIN, END = "// BEGIN GENERATED", "// END GENERATED"
ROW = re.compile(r'\(\s*"([^"]+)"\s*,\s*(0x[0-9a-f]+)\s*,\s*(-?\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,'
                 r'\s*(-?\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,?\s*\)')

RUST_HEAD = '''//! Node #115 profile-clock deadline `0x3d66200` on binary64 seconds, against results interpreted
//! from the target bytes (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). The
//! table is written by research/work-items/RE-008-node115-profile-clock-deadline-execution/verify.py
//! --write, which re-derives it from the ELF and rejects any edit. Each row is (name, seconds as
//! f64 bits, start days from CE, second of day, nanos, the (secs, nanos) that 0x15ed960 returns, and
//! the deadline's days, second of day and nanos). The profile clocks pass state +0x348 (0x3c3eb71)
//! and +0x340 (0x3c3ebe4) to this deadline; the model imports them with set_profile_cooldowns.

use node115_staking::{JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput};

type Case = (&'static str, u64, i32, u32, u32, u64, u32, i32, u32, u32);

'''

RUST_TAIL = '''

fn profile() -> ValidatorProfileInput {
    ValidatorProfileInput {
        signer: [3; 20],
        name: "alice".into(),
        description: "test".into(),
        node_ip: [8, 8, 8, 8],
        commission_bps: 100,
        disable_delegations: false,
    }
}

/// The immediate predecessor of `t` in the (i32, u32, u32) order that both clocks compare.
fn predecessor(t: JailingTime) -> JailingTime {
    if t.nanos > 0 {
        JailingTime::new(t.major, t.seconds, t.nanos - 1)
    } else if t.seconds > 0 {
        JailingTime::new(t.major, t.seconds - 1, u32::MAX)
    } else {
        JailingTime::new(t.major - 1, u32::MAX, u32::MAX)
    }
}

#[test]
fn imported_cooldowns_match_node115_conversion() {
    assert_eq!(CASES.len(), %(cases)d);
    for &(name, bits, _, _, _, secs, nanos, _, _, _) in CASES {
        let seconds = f64::from_bits(bits);
        let mut state = ValidatorLifecycleState::default();
        state.set_profile_cooldowns(seconds, seconds);
        let local = (
            state.per_validator_change_cooldown_secs,
            state.per_validator_change_cooldown_nanos,
        );
        let global = (
            state.global_change_cooldown_secs,
            state.global_change_cooldown_nanos,
        );
        assert_eq!(local, (secs, nanos), "{name}");
        assert_eq!(global, (secs, nanos), "{name}");
    }
}

#[test]
fn profile_clocks_unlock_exactly_at_node115_deadline() {
    let owner = [1; 20];
    for &(name, bits, days, secs, frac, _, _, end_days, end_secs, end_nanos) in CASES {
        let start = JailingTime::new(days, secs, frac);
        let deadline = JailingTime::new(end_days, end_secs, end_nanos);
        let seconds = f64::from_bits(bits);
        for local in [true, false] {
            let mut state = ValidatorLifecycleState {
                permissionless: true,
                ..Default::default()
            };
            state
                .register_validator(StakingChain::Mainnet, start, owner, profile(), 0, 0)
                .unwrap();
            state
                .validators
                .get_mut(&owner)
                .unwrap()
                .last_signer_or_ip_change = start;
            state.last_global_signer_or_ip_change = start;
            if local {
                state.set_profile_cooldowns(seconds, 0.0);
            } else {
                state.set_profile_cooldowns(0.0, seconds);
            }
            // With the local cooldown at zero, the local clock rejects only times before `start`.
            let tag = if local || deadline == start {
                0x135
            } else {
                0x136
            };
            let before = state.clone();
            let early = state.change_profile(predecessor(deadline), owner, profile());
            assert_eq!(
                early.map_err(|e| e.native_tag()),
                Err(tag),
                "{name} local={local}"
            );
            assert_eq!(state, before, "{name} local={local}");
            let on_time = state.change_profile(deadline, owner, profile());
            assert!(on_time.is_ok(), "{name} local={local}: {on_time:?}");
        }
    }
}
'''


def render_rust(rows):
    lines = ["#[rustfmt::skip]", "const CASES: &[Case] = &["]
    for row in rows:
        (secs, nanos), (days, end_secs, end_nanos) = row["duration"], row["deadline"]
        lines.append('    ("%s", %#018x, %d, %d, %d, %d, %d, %d, %d, %d),' % (
            row["name"], row["x"], row["days"], row["secs"], row["frac"], secs, nanos, days, end_secs, end_nanos))
    lines.append("];")
    return RUST_HEAD + BEGIN + "\n" + "\n".join(lines) + "\n" + END + RUST_TAIL % {"cases": len(rows)}


def parse_rust(text):
    require(text.count(BEGIN) == 1 and text.count(END) == 1, "generated markers")
    block = text.split(BEGIN)[1].split(END)[0]
    rows = []
    for match in ROW.finditer(block):
        name, xbits, days, secs, frac, d_secs, d_nanos, e_days, e_secs, e_nanos = match.groups()
        rows.append({"name": name, "x": int(xbits, 16), "days": int(days), "secs": int(secs), "frac": int(frac),
                     "duration": (int(d_secs), int(d_nanos)), "deadline": (int(e_days), int(e_secs), int(e_nanos))})
    require(len(rows) == len(re.findall(r'\(\s*"', block)), "unparsed Rust rows")
    return rows


def rustfmt(path):
    tool = shutil.which("rustfmt")
    if tool:
        subprocess.run([tool, "--edition", "2024", str(path)], check=True)


def cargo_test():
    result = subprocess.run(["cargo", "test", "--offline", "--locked", "--manifest-path",
                             str(ROOT / "src" / "node115-staking" / "Cargo.toml"), "--test",
                             "profile_clock_deadline_115"], capture_output=True, text=True,
                            env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target" / "node115-staking")))
    print(result.stdout[-1500:])
    require(result.returncode == 0, "cargo test failed:\n" + result.stderr[-3000:])


# ----- summary -----

def summarise(rows):
    paths, outcomes = {}, {"stays_in_leap_second": [], "max_fallback": [], "i64_nanosecond_cap": [],
                           "deadline_equals_start": []}
    for row in rows:
        path = x_path(row["x"])
        paths.setdefault(path, {})
        duration = "%d.%09d" % row["duration"]
        paths[path][duration] = paths[path].get(duration, 0) + 1
        secs, nanos = row["duration"]
        if row["frac"] >= BILLION and row["deadline"][2] >= BILLION:
            outcomes["stays_in_leap_second"].append(row["name"])
        if row["deadline"] == (MAX_DAYS,) + MAX_WORDS[1:]:
            outcomes["max_fallback"].append(row["name"])
        if secs * BILLION + nanos >= I64_MAX:
            outcomes["i64_nanosecond_cap"].append(row["name"])
        if row["deadline"] == (row["days"], row["secs"], row["frac"]):
            outcomes["deadline_equals_start"].append(row["name"])
    fallback = paths.get("fallback", {})
    summary = {"rows_by_converter_path": {path: sum(v.values()) for path, v in sorted(paths.items())},
               "fallback_durations": dict(sorted(fallback.items())),
               "zero_path_durations": dict(sorted(paths.get("zero", {}).items()))}
    summary.update({key: len(value) for key, value in outcomes.items()})
    return summary, outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the Rust table and records.json")
    parser.add_argument("--cargo", action="store_true", help="also run the generated Rust test")
    args = parser.parse_args()

    image = load_image()
    facts = static_facts(image)
    table = cases()
    require(len({case["name"] for case in table}) == len(table) == 2 * len(NAMED_X) + 330, "case names")
    for case in table:
        require(decode_date(encode(case["days"])) == case["days"], "codec round trip %d" % case["days"])
    results, harness = interpret(image)
    halts = [(case["name"], result) for case, result in zip(table, results) if isinstance(result, str)]
    require(not halts, "interpretation stopped: %r" % halts[:3])
    require(set(LOCAL_SITES) == {"0x15eda7e"}, "locally decoded sites: %s" % sorted(LOCAL_SITES))

    seen = harness.machine.seen
    coverage = {}
    for start in (DEADLINE, CONVERT, ROUND, 0x162A9A0, 0x16290D0):
        starts = [insn.address for insn in disassemble(image, start)]
        missed = [va for va in starts if va not in seen]
        coverage["%#x" % start] = {"instructions": len(starts), "executed": len(starts) - len(missed)}
        if start in (DEADLINE, CONVERT, ROUND):
            coverage["%#x" % start]["not_executed"] = ["%#x" % va for va in missed]

    rows = []
    for case, (duration, deadline) in zip(table, results):
        require(deadline[0] <= MAX_DAYS and duration[1] < BILLION, "result range %s" % case["name"])
        rows.append(dict(case, duration=duration, deadline=deadline))
    summary, outcomes = summarise(rows)
    controls = run_controls(image, results)

    records = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": len(image.blob)},
        "static": facts,
        "interpreter": "tools/x86_115.py Machine; 0x3d66200, 0x15ed960, 0x63efe40, 0x162a9a0 and 0x16290d0 run; "
                       "nothing stubbed",
        "locally_decoded": LOCAL_SITES,
        "coverage": coverage,
        "cases": {"total": len(rows), "named": 2 * len(NAMED_X), "random": 330},
        "summary": summary,
        "outcome_rows": outcomes,
        "results_sha256": hashlib.sha256(json.dumps([[r["name"], list(r["duration"]), list(r["deadline"])]
                                                     for r in rows], sort_keys=True).encode()).hexdigest(),
        "controls": controls,
        "rows": [{"name": r["name"], "class": r["class"], "x": "%#018x" % r["x"], "x_value": repr(f64(r["x"])),
                  "path": x_path(r["x"]), "days": r["days"], "secs": r["secs"], "frac": r["frac"],
                  "duration": list(r["duration"]), "deadline": list(r["deadline"])} for r in rows],
    }

    if args.write:
        RUST_TEST.write_text(render_rust(rows))
        rustfmt(RUST_TEST)
        RECORDS.write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    parsed = parse_rust(RUST_TEST.read_text())
    expected_rows = [{key: row[key] for key in ("name", "x", "days", "secs", "frac", "duration", "deadline")}
                     for row in rows]
    require(parsed == expected_rows, "the Rust table differs from the interpreted results")
    require("assert_eq!(CASES.len(), %d);" % len(rows) in RUST_TEST.read_text(), "Rust test count")
    require(RUST_TEST.read_text() == render_rust(rows),
            "the Rust test differs from verify.py's rendering outside the table (hand edit or rustfmt drift)")
    require(json.loads(RECORDS.read_text()) == records, "records.json differs from the re-derived records")

    print(json.dumps({key: records[key] for key in ("cases", "coverage", "summary", "results_sha256")}, indent=1, sort_keys=True))
    print("controls:", ", ".join("%s -> %s" % (name, value["first_changed_case"] if isinstance(value, dict)
                                               else value) for name, value in controls.items()))
    print("ok: %d cases interpreted; the Rust table and records.json match" % len(rows))
    if args.cargo:
        cargo_test()
        print("ok: set_profile_cooldowns and the profile clocks reproduce all %d interpreted results" % len(rows))


if __name__ == "__main__":
    main()
