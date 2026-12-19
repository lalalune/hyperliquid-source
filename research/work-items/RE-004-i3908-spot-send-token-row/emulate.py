#!/usr/bin/env python3
"""RE-004 #3908: spotSend's token lookup and amount helper, run from node #115 bytes.

Part A runs the token-name lookup 0x46dbba0 (GOT 0x64e50f8) and everything it reaches in
#115: the ':' split 0x167ff90, the collect 0x1532ee0, the 16-byte hex reader 0x5bb84d0,
the identifier B-tree search 0x3c49540, the exclusion check 0x3c07600, the outcome
lookups 0x3c06c10 and 0x3c068c0, the error drop 0x46ec470. The spot metadata is built
in emulated memory: token rows of 0x158 bytes (name at +0x38/+0x40, decimals at +0x49),
one B-tree leaf of identifiers at +0x268, one B-tree leaf of excluded indices at
+0x48+0x1b8 and zero or one outcome entry at +0x48+0x98.

Part B runs spotSend's amount helper 0x2c00460 end to end on the same metadata: the
spot-send switch at exchange +0x42ac, the lookup above, the amount text 0x43099f0, the
row bound and decimal byte, the scaler 0x421e9d0 in tolerant mode, the request handed
to the body 0x2bfd360 (a Python stand-in that records it and answers), and the tail
that copies an error or frees the success value.

Only libc (memcpy/memmove/memset/bcmp/memcmp) and the allocator (jemalloc malloc and
sdallocx) are served by Python, through the machine of the sibling packet
RE-004-i3908-spot-amount-text-to-units. Panics are recorded at their #115 entry:
Option::unwrap_failed 0x1680c10, panic_bounds_check 0x1680cbf, raw_vec handle_error
0x141e264. The captured binary is never executed: its bytes are read as data after the
SHA-256 check.

  python3 emulate.py --write      regenerate fixtures.tsv, lookup.tsv, helper.tsv and summary.json
  python3 emulate.py --verify     regenerate in memory and require the committed files
  python3 emulate.py --self-test  --verify plus byte-patch corruption controls
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "spot_amount_text_emulate", HERE.parent / "RE-004-i3908-spot-amount-text-to-units" / "emulate.py")
R1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R1)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELPER, HELPER_END = 0x2C00460, 0x2C007DD
LOOKUP, LOOKUP_END = 0x46DBBA0, 0x46DC0AC
GOT_LOOKUP = 0x64E50F8
BODY = 0x2BFD360
UNWRAP_FAILED, BOUNDS, RAW_VEC_ERROR = 0x1680C10, 0x1680CBF, 0x141E264
SPOT_META_119 = 0x64768D8  # Location l1/src/spot_meta.rs:119:33
OK_TAG = 0x1A2
GOT_SCALER, SCALER, SCALER_REFUSED = 0x64E6468, 0x421E9D0, 0xAC

H = X.HEAP_BASE
EXCH = H + 0x200000          # exchange; +0x42ac spot-send switch, +0x90 spot metadata
META = EXCH + 0x90
P48 = META + 0x48
ROWS = H + 0x210000
NAME_STORE = H + 0x220000
IDS_LEAF = H + 0x230000
EXCL_LEAF = H + 0x231000
OUTCOMES = H + 0x232000
NAME_IN = H + 0x240000
AMOUNT = H + 0x241000        # String {cap, ptr, len}
AMOUNT_TEXT = H + 0x241100
SENDER = H + 0x242000
DEST = H + 0x242100
OUT = H + 0x250000
BODY_VEC = H + 0x260000      # pointer the body stand-in returns in its success value
ROW = 0x158
I64_MIN = 1 << 63


def tid(i):
    """Identifier of token i in these fixtures: 16 bytes, first byte = i."""
    return bytes([i]) + bytes(range(0x10 + i, 0x1F + i))


OOB_ID = bytes([0x7F] * 16)  # stored with index 42, beyond every row table
NAMES_STD = ["USDC", "PURR", "ABC", "HYPE", "ZERO", "BIG", "abc", "", "a:b", "EXCL"]
DIGITS_STD = [8, 5, 2, 8, 0, 18, 6, 3, 1, 4]

# name -> (rows as (name, digits), ids {id: index}, excluded {index}, outcome (key, side0, side1) or None)
CONFIGS = {
    "plain": (list(zip(NAMES_STD, DIGITS_STD)), {**{tid(i): i for i in range(10)}, OOB_ID: 42}, set(), None),
    "full": (list(zip(NAMES_STD, DIGITS_STD)), {**{tid(i): i for i in range(10)}, OOB_ID: 42}, {9}, (7, 3, 4)),
    "one": ([("USDC", 6)], {tid(0): 0}, set(), None),
    "none": ([], {}, set(), None),
}


def hexid(i, prefix="0x", upper=False):
    h = tid(i).hex()
    return prefix + (h.upper() if upper else h)


NAMES = [
    "USDC", "PURR", "usdc", "USD", "USDCX", "", "ABC", "HYPE", "EXCL", ":", "::", "a:b", "a:b:c",
    "ABC:" + hexid(2), "ABC:" + hexid(2, ""), "ABC:" + hexid(2, upper=True), "ABC:" + hexid(2, "0X"),
    "ABC:0x " + tid(2).hex()[:7] + "\t" + tid(2).hex()[7:] + "\r\n", "ABC:" + hexid(2)[:-1],
    "ABC:" + hexid(2) + "00", "ABC:" + hexid(2) + ":", ":ABC:" + hexid(2), "ABC:", "ABC:0x",
    "abc:" + hexid(2), "abc:" + hexid(6), "ABD:" + hexid(2), "ABC:" + hexid(3), "USDC:" + hexid(0),
    "PURR:" + hexid(1), "HYPE:" + hexid(3), "BIG:" + hexid(5), "ZERO:" + hexid(4), ":" + hexid(7),
    "a:b:" + hexid(8), "EXCL:" + hexid(9), "X:0x" + OOB_ID.hex(), "USDC:" + hexid(1),
    "ABC:" + hexid(2) + " ", "ABC: " + hexid(2, ""), "ABC:+" + hexid(2, ""),
    "outcomeToken70", "outcomeToken71", "outcomeToken72", "outcomeToken79", "outcomeToken80",
    "outcomeToken+70", "outcomeToken+71", "outcomeToken070", "outcomeToken7", "outcomeToken",
    "outcomeToken+", "outcomeToken-", "outcomeToken-70", "outcomeToken 70", "outcomeToken70 ",
    "outcometoken70", "outcomeToken1", "outcomeToken0", "outcomeToken+0", "outcomeToken00",
    "outcomeToken18446744073709551615", "outcomeToken18446744073709551616",
    "outcomeToken99999999999999999999", "outcomeToken70:" + hexid(3), "nope",
]

AMOUNTS = ["0", "1", "1.23", "1.230009", "1.23001", "2.5", "-1", "-0", "NaN", "", " 1", "1e3",
           "1_000", "0.00000001", "0.000000005", "92233720368.54775807", "9223372036854775807",
           "18446744073709551615", "79228162514264337593543950335"]
HELPER_NAMES = ["USDC", "PURR", "ABC", "ABC:" + hexid(2), "abc:" + hexid(6), "ZERO:" + hexid(4),
                "BIG:" + hexid(5), "EXCL:" + hexid(9), "outcomeToken70", "outcomeToken71", "nope", "",
                "X:0x" + OOB_ID.hex()]
TIME = 0x123456789A


class Panic(Exception):
    pass


# Blocker: tools/x86_115.py has no pinsrw. 0x46dbba0 formats the outcome number with
# `pinsrw $1, (%rsi,%r8,2), %xmm0` at 0x46dbe43 (bytes 66 42 0f c4 04 46 01) once it has four
# or more digits. The shared tool is left unchanged; this process decodes `66 [rex] 0f c4 /r ib`
# with the shared movd decoder (same ModRM form, 0f 6e) and executes the word insert here.
_shared_decode = X.decode


def _decode(read, va):
    head = read(va, 4)
    at = 2 if head[0] == 0x66 and 0x40 <= head[1] <= 0x4F else 1
    if head[0] != 0x66 or head[at] != 0x0F or head[at + 1] != 0xC4:
        return _shared_decode(read, va)

    def as_movd(addr, count):
        data = bytearray(read(addr, count))
        if addr <= va + at + 1 < addr + count:
            data[va + at + 1 - addr] = 0x6E
        return bytes(data)

    row = _shared_decode(as_movd, va)
    if row.op != "movd" or row.a[0] != "x":
        raise X.EvidenceError("pinsrw form not decoded at %#x" % va)
    lane = read(va + row.size, 1)[0] & 7
    return X.Insn(va, row.size + 1, "pinsrw", row.a, row.b, 2, target=lane)


X.decode = _decode


def _with_pinsrw(m):
    plain = m.step

    def step(row):
        if row.op != "pinsrw":
            return plain(row)
        word = m.regs[row.b[1]] & 0xFFFF if row.b[0] == "r" else m.get(row.b, 2)
        shift = 16 * row.target
        m.xmm[row.a[1]] = m.xmm[row.a[1]] & ~(0xFFFF << shift) | word << shift
        return row.next

    m.step = step
    return m


class Machine:
    """The sibling packet's machine plus the panic entries and the body stand-in."""

    def __init__(self, image, patches=None):
        m = _with_pinsrw(R1.build_machine(image, patches))
        if image.relative()[GOT_LOOKUP] != LOOKUP:
            raise X.EvidenceError("GOT 0x64e50f8 no longer names 0x46dbba0")
        self.m = m
        self.frees = []
        self.request = None
        self.body_answer = "ok0"
        self.scaler_calls = []
        if image.relative()[GOT_SCALER] != SCALER:
            raise X.EvidenceError("GOT 0x64e6468 no longer names 0x421e9d0")
        sdallocx = R1.SDALLOCX

        def unwrap(mm):
            raise Panic("unwrap_failed@%s" % loc(image, mm.regs[X.RDI]))

        def bounds(mm):
            raise Panic("bounds:%d/%d@%s" % (mm.regs[X.RDI], mm.regs[X.RSI], loc(image, mm.regs[X.RDX])))

        def raw_vec(mm):
            raise Panic("raw_vec:%d,%d" % (mm.regs[X.RDI] & 0xFFFFFFFF, mm.regs[X.RSI]))

        def free(mm):
            self.frees.append((mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX] & 0xFFFFFFFF))

        def body(mm):
            if mm.regs[X.RSI] != EXCH:
                raise X.Halt("body did not receive the exchange")
            self.request = mm.memory.bytes_at(mm.regs[X.RDX], 0xB8)
            out = mm.regs[X.RDI]
            if self.body_answer == "ok0":
                mm.memory.put_bytes(out, struct.pack("<HxxxxxxQQ", OK_TAG, 0, 0))
            elif self.body_answer == "ok5":
                mm.memory.put_bytes(out, struct.pack("<HxxxxxxQQ", OK_TAG, 5, BODY_VEC))
            else:  # an error value whose 0x70 bytes must come back unchanged
                mm.memory.put_bytes(out, struct.pack("<H", 0x106) + bytes(range(2, 0x70)))
            mm.regs[X.RAX] = out

        m.calls[UNWRAP_FAILED] = unwrap
        m.calls[BOUNDS] = bounds
        m.calls[RAW_VEC_ERROR] = raw_vec
        m.calls[sdallocx] = free
        m.calls[BODY] = body

        # 0x421e9d0 runs in the vetted evaluator of tools/decimal_amount_scaler_115.py
        # (x86_115 lacks its 128-bit multiply); the decimal, mode and digits come from
        # the #115 caller's registers and memory, the tag and value go back to its frame.
        scaler_image = R1.S.load_image(image.blob)

        def scaler(mm):
            flags, hi, lo, mid = struct.unpack("<IIII", mm.memory.bytes_at(mm.regs[X.RSI], 16))
            outcome, touches, _steps, _seen = R1.S.run_scaler(
                scaler_image, flags, hi, lo, mid, mm.regs[X.RDX] & 0xFF, mm.regs[X.RCX] & 0xFF)
            self.scaler_calls.append((mm.regs[X.RDX] & 0xFF, mm.regs[X.RCX] & 0xFF, touches))
            out = mm.regs[X.RDI]
            if outcome[0] == "ok":
                mm.memory.put_bytes(out, struct.pack("<HxxxxxxQ", OK_TAG, outcome[1]))
            else:
                mm.memory.put_bytes(out, struct.pack("<H", SCALER_REFUSED) + bytes(14))
            mm.regs[X.RAX] = out

        m.calls[SCALER] = scaler


def loc(image, slot):
    path, line, col = image.location(slot, image.relative())
    return "%s:%d:%d" % (path.rsplit("/src/", 1)[-1] if "/z_vendor/" in path else path, line, col)


def put_state(mm, cfg, switch=0):
    rows, ids, excluded, outcome = CONFIGS[cfg]
    mem = mm.memory
    mem.put_bytes(EXCH, bytes(0x4400))
    mem.write(EXCH + 0x42AC, 1, switch)
    # token rows; every byte the code does not name is a mark
    table = bytearray(b"\x5a" * (ROW * max(len(rows), 1)))
    at = NAME_STORE
    for i, (name, digits) in enumerate(rows):
        data = name.encode()
        mem.put_bytes(at, data or b"\0")
        struct.pack_into("<QQ", table, ROW * i + 0x38, at, len(data))
        table[ROW * i + 0x49] = digits
        at += 0x40
    mem.put_bytes(ROWS, bytes(table))
    mem.write(META + 0x20, 8, ROWS)
    mem.write(META + 0x28, 8, len(rows))
    # identifiers: BTreeMap<[u8; 16], usize> as one leaf (keys +0, values +0xb8, len +0x112)
    mem.write(META + 0x268, 8, I64_MIN)
    if ids:
        leaf = bytearray(0x118)
        for i, (key, value) in enumerate(sorted(ids.items())):
            leaf[16 * i:16 * i + 16] = key
            struct.pack_into("<Q", leaf, 0xB8 + 8 * i, value)
        struct.pack_into("<H", leaf, 0x112, len(ids))
        mem.put_bytes(IDS_LEAF, bytes(leaf))
        mem.write(META + 0x270, 8, IDS_LEAF)
    mem.write(META + 0x278, 8, 0)
    # excluded indices: B-tree leaf of u64 at +0x48+0x1b8 (keys +8, len +0x62)
    if excluded:
        leaf = bytearray(0x68)
        for i, key in enumerate(sorted(excluded)):
            struct.pack_into("<Q", leaf, 8 + 8 * i, key)
        struct.pack_into("<H", leaf, 0x62, len(excluded))
        mem.put_bytes(EXCL_LEAF, bytes(leaf))
        mem.write(P48 + 0x1B8, 8, EXCL_LEAF)
    mem.write(P48 + 0x1C0, 8, 0)
    # outcomes: one entry of 0xa0 bytes, key +0x98, index for side 0 at +0x18, side 1 at +0x38
    if outcome:
        key, side0, side1 = outcome
        entry = bytearray(b"\x5a" * 0xA0)
        struct.pack_into("<Q", entry, 0x98, key)
        struct.pack_into("<Q", entry, 0x18, side0)
        struct.pack_into("<Q", entry, 0x38, side1)
        mem.put_bytes(OUTCOMES, bytes(entry))
        mem.write(P48 + 0x98, 8, OUTCOMES)
        mem.write(P48 + 0xA0, 8, 1)


def digits_of(cfg, index):
    return CONFIGS[cfg][0][index][1]


def reset(mach):
    mm = mach.m
    mm.memory.reset()
    mm.arena.next = R1.ARENA
    mach.frees, mach.request, mach.scaler_calls = [], None, []


def lookup(mach, cfg, name):
    """0x46dbba0(name, len, meta) -> 'hit:<index>', 'miss' or 'panic:...'."""
    reset(mach)
    mm = mach.m
    put_state(mm, cfg)
    data = name.encode()
    mm.memory.put_bytes(NAME_IN, data or b"\0")
    try:
        mm.run(LOOKUP, {X.RDI: NAME_IN, X.RSI: len(data), X.RDX: META})
    except Panic as exc:
        return "panic:%s" % exc
    found = mm.regs[X.RAX] & 0xFF
    if found not in (0, 1):
        raise X.Halt("lookup returned %#x" % found)
    return "hit:%d" % mm.regs[X.RDX] if found else "miss"


def helper(mach, cfg, switch, name, amount, answer="ok0"):
    """0x2c00460 end to end; returns one result field."""
    reset(mach)
    mach.body_answer = answer
    mm = mach.m
    put_state(mm, cfg, switch)
    data = name.encode()
    text = amount.encode()
    mm.memory.put_bytes(NAME_IN, data or b"\0")
    mm.memory.put_bytes(AMOUNT_TEXT, text or b"\0")
    mm.memory.put_bytes(AMOUNT, struct.pack("<QQQ", len(text), AMOUNT_TEXT, len(text)))
    mm.memory.put_bytes(SENDER, bytes(range(1, 21)))
    mm.memory.put_bytes(DEST, bytes(range(0xA1, 0xB5)))
    mm.memory.put_bytes(OUT, b"\xcc" * 0x70)
    try:
        mm.run(HELPER, {X.RDI: OUT, X.RSI: EXCH, X.RDX: SENDER, X.RCX: DEST, X.R8: NAME_IN, X.R9: len(data)},
               stack=(AMOUNT, 1, TIME))
    except Panic as exc:
        return "panic:%s" % exc
    tag = mm.memory.read(OUT, 2)
    frees = mach.frees
    if tag == OK_TAG:
        req = mach.request
        if req is None:
            raise X.Halt("success without a body call")
        time_tag, time, kind = struct.unpack_from("<QQQ", req, 0)
        token, units, zero = struct.unpack_from("<QQQ", req, 0x20)
        if (time_tag, time, kind, zero, req[0xB0]) != (1, TIME, 3, 0, 0):
            raise X.Halt("request header %r" % ((time_tag, time, kind, zero, req[0xB0]),))
        if req[0x88:0x9C] != bytes(range(1, 21)) or req[0x9C:0xB0] != bytes(range(0xA1, 0xB5)):
            raise X.Halt("request addresses moved")
        want = [(BODY_VEC, 5, 0)] if answer == "ok5" else []
        if [f for f in frees if f[0] == BODY_VEC] != want:
            raise X.Halt("success value not freed as expected: %r" % frees)
        if [c[:2] for c in mach.scaler_calls] != [(1, digits_of(cfg, token))]:
            raise X.Halt("scaler not called once in tolerant mode with the row digits")
        return "ok:%d:%d" % (token, units)
    if mach.request is not None and answer == "err":
        if mm.memory.bytes_at(OUT + 2, 0x6E) != bytes(range(2, 0x70)):
            raise X.Halt("body error not copied")
        return "body_err:%#x" % tag
    if mach.request is not None:
        raise X.Halt("body called but helper failed")
    if tag == 0x107:
        cap, ptr, length = struct.unpack("<QQQ", mm.memory.bytes_at(OUT + 8, 24))
        copy = mm.memory.bytes_at(ptr, length) if length else b""
        if cap != length or copy != data or (length and ptr == NAME_IN):
            raise X.Halt("0x107 does not carry an owned copy of the name")
        return "err:0x107"
    return "err:%#x" % tag


def fixtures():
    """The metadata of each configuration, for the Rust comparison."""
    rows = ["kind\tconfig\tkey\tvalue"]
    for cfg, (tokens, ids, excluded, outcome) in CONFIGS.items():
        for i, (name, digits) in enumerate(tokens):
            rows.append("row\t%s\t%s\t%d" % (cfg, name.encode().hex(), digits))
        for key, index in sorted(ids.items()):
            rows.append("id\t%s\t%s\t%d" % (cfg, key.hex(), index))
        for index in sorted(excluded):
            rows.append("excluded\t%s\t-\t%d" % (cfg, index))
        if outcome:
            rows.append("outcome\t%s\t%d\t%d,%d" % ((cfg,) + outcome))
    return "\n".join(rows) + "\n"


def generate(image, patches=None, parts="AB"):
    mach = Machine(image, patches)
    out = {"fixtures.tsv": fixtures()}
    stats = {}
    if "A" in parts:
        rows = ["config\tname_hex\tresult"]
        mix = {}
        for cfg in CONFIGS:
            for name in NAMES:
                r = lookup(mach, cfg, name)
                mix[r.split(":")[0]] = mix.get(r.split(":")[0], 0) + 1
                rows.append("%s\t%s\t%s" % (cfg, name.encode().hex(), r))
        out["lookup.tsv"] = "\n".join(rows) + "\n"
        stats["lookup"] = {"rows": len(rows) - 1, **mix}
    if "B" in parts:
        rows = ["config\tswitch\tname_hex\tamount_hex\tbody\tresult"]
        mix = {}
        for cfg in ("plain", "full", "one", "none"):
            for name in HELPER_NAMES:
                for amount in AMOUNTS:
                    for switch in (0, 1):
                        r = helper(mach, cfg, switch, name, amount)
                        key = r.split("@")[0] if r.startswith(("err", "panic")) else r.split(":")[0]
                        mix[key] = mix.get(key, 0) + 1
                        rows.append("%s\t%d\t%s\t%s\tok0\t%s" % (cfg, switch, name.encode().hex(), amount.encode().hex(), r))
        # the success tail: a value with a buffer is freed, an error from the body comes back whole
        for answer in ("ok5", "err"):
            for name, amount in (("ABC", "1.23"), ("USDC", "0")):
                r = helper(mach, "plain", 0, name, amount, answer)
                mix[answer] = mix.get(answer, 0) + 1
                rows.append("plain\t0\t%s\t%s\t%s\t%s" % (name.encode().hex(), amount.encode().hex(), answer, r))
        out["helper.tsv"] = "\n".join(rows) + "\n"
        stats["helper"] = {"rows": len(rows) - 1, **mix}
    return out, stats


# Byte patches inside 0x46dbba0 and 0x2c00460; each must change at least one emitted row.
CONTROLS = [
    ("lookup_two_parts_2_to_3", 0x46DBC10, 0x02, 0x03, "A"),       # cmp qword [rsp+0xa0],2
    ("lookup_usdc_word", 0x46DBD0E, 0x55, 0x56, "A"),               # cmp dword [r14],"USDC"
    ("lookup_purr_index_1_to_2", 0x46DBD1F + 1, 0x01, 0x02, "A"),   # mov r13d,1
    ("lookup_row_name_len_jne_to_je", 0x46DBCE9, 0x75, 0x74, "A"),  # cmp [row+0x40],rbp
    ("lookup_exclusion_jne_to_je", 0x46DBCCD, 0x75, 0x74, "A"),     # test al,al after 0x3c07600
    ("lookup_outcome_side_1_to_2", 0x46DBFB0 + 3, 0x01, 0x02, "A"),  # cmp r15,1
    ("lookup_outcome_side_stride", 0x46DBFBA + 2, 0x20, 0x28, "A"),  # mov r15d,0x20
    ("lookup_row_bound_jae_to_jb", 0x46DBCD3 + 1, 0x83, 0x82, "A"),  # cmp r13,[rbx+0x28]
    ("helper_switch_je_to_jne", 0x2C0047E, 0x74, 0x75, "B"),       # cmp byte [rsi+0x42ac],0
    ("helper_digits_offset_49_to_48", 0x2C00527 + 4, 0x49, 0x48, "B"),  # movzx ecx,[rax+rcx+0x49]
    ("helper_mode_1_to_0", 0x2C00539 + 1, 0x01, 0x00, "B"),        # mov edx,1 (tolerant)
    ("helper_row_bound_jae_to_jb", 0x2C00513 + 1, 0x83, 0x82, "B"),  # cmp r12,[r14+0xb8]
    ("helper_kind_3_to_4", 0x2C005BE + 5, 0x03, 0x04, "B"),        # mov qword [rsp+0x20],3
]


# spotSend's dispatcher (0x2c09980) calls the lookup at 0x2c09c78 and then the first admission
# pass 0x2c202b0, whose token key takes the same row with the same unwrap before 0x2c00460 runs.
# Static anchors (not emulated): (address, bytes, what they show).
STATIC = [
    (0x2C09C78, "ff157ab48d03", "call [0x64e50f8] (0x46dbba0) in the dispatcher"),
    (0x2C20572, "493b96b8000000", "cmp rdx, [r14+0xb8]: token index against the row count"),
    (0x2C20579, "0f830e010000", "jae 0x2c2068d"),
    (0x2C2068D, "488d3d44628503", "lea rdi, [0x64768d8] (l1/src/spot_meta.rs:119:33)"),
    (0x2C20694, "ff1596f18b03", "call [0x64df830] (Option::unwrap_failed 0x1680c10)"),
]


def load():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA:
        raise SystemExit("target digest differs from node #115")
    image = X.Image(blob)
    for va, raw, what in STATIC:
        at = image.offset(va)
        if blob[at:at + len(raw) // 2].hex() != raw:
            raise SystemExit("static anchor %#x (%s) moved" % (va, what))
    if image.fde(0x2C202B0) != (0x2C202B0, 0x2C206AB) or image.relative()[0x64DF830] != UNWRAP_FAILED:
        raise SystemExit("0x2c202b0 FDE or the unwrap slot moved")
    for start, end in ((HELPER, HELPER_END), (LOOKUP, LOOKUP_END)):
        if image.fde(start) != (start, end):
            raise SystemExit("FDE of %#x is not [%#x, %#x)" % (start, start, end))
    return image, blob


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    image, blob = load()
    for name, va, old, _new, _part in CONTROLS:
        if blob[image.offset(va)] != old:
            raise SystemExit("control %s: byte at %#x is %#x, not %#x" % (name, va, blob[image.offset(va)], old))
    files, stats = generate(image)
    summary = json.dumps(stats, indent=1, sort_keys=True) + "\n"
    if a.write:
        for fname, text in files.items():
            (HERE / fname).write_text(text)
        (HERE / "summary.json").write_text(summary)
        print("wrote", stats)
        return 0
    for fname, text in files.items():
        if (HERE / fname).read_text() != text:
            raise SystemExit("%s differs from the #115 emulation" % fname)
    if (HERE / "summary.json").read_text() != summary:
        raise SystemExit("summary.json differs")
    print("%d lookup rows and %d helper rows re-derived from #115 bytes" % (
        stats["lookup"]["rows"], stats["helper"]["rows"]))
    if a.self_test:
        rejected = 0
        for name, va, _old, new, part in CONTROLS:
            try:
                mutated, _ = generate(image, {va: new}, part)
                key = "lookup.tsv" if part == "A" else "helper.tsv"
                changed = mutated[key] != files[key]
            except (X.Halt, X.EvidenceError) as exc:
                changed = True
                print("  halted: %s" % exc)
            rejected += changed
            print("control %-34s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        print("%d/%d byte-patch controls rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
