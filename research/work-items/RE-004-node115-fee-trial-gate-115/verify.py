#!/usr/bin/env python3
"""RE-004 #3913: interpret node #115 start_fee_trial 0x3c18390..0x3c18a7e on boundary cases.

Reads the pinned ELF only; the binary is never executed. The shared offline interpreter
tools/x86_115.py walks start_fee_trial from its entry to its return on the caller-only path
(r9 = 0, no linked users). Boundaries are hooks that check their arguments:

* 0x4716f00, the fee map lookup (rdi = tracker + 0xb0, rsi = the 20-byte user key);
* 0x36a5540, the request converter (rsi = the request); it returns status 0x1a2 and the case's
  four rates at out + 8, in converter order;
* slot 0x64e0aa8 (RELA -> 0x1506a00, panicking NaiveDate + Days) with esi = 90 and slot
  0x64e0aa0 (RELA -> 0x16290d0, checked add) with esi = 14, both modeled as day-count addition;
* 0x4717720 and 0x4717c50, the map entry and its insertion; the insertion returns a fresh
  value buffer that the function then fills.

The shared decoder does not model cmpltpd, cmpneqpd, cmpunordpd, shufps, movmskps or minpd. Those
register forms are decoded and executed here, and every site that used one is recorded.

    python3 research/work-items/RE-004-node115-fee-trial-gate-115/verify.py [--write]

--write regenerates cases.tsv, the vectors read by src/node115-fees/tests/tier_selection.rs.
Without it the file must equal the regenerated text.
"""

import hashlib
import json
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3C18390, 0x3C18A7E
LOOKUP, CONVERT, ENTRY, INSERT = 0x4716F00, 0x36A5540, 0x4717720, 0x4717C50
SLOT_DAYS, SLOT_CHECKED, SLOT_PANIC = 0x64E0AA8, 0x64E0AA0, 0x64DF770
DAYS_FN, CHECKED_FN, PANIC_LOCATION, PANIC_TEXT = 0x1506A00, 0x16290D0, 0x63FC130, 0x465A73
MARK_DAYS, MARK_CHECKED = x.MARK_BASE + 0x100, x.MARK_BASE + 0x200

H = x.HEAP_BASE
TRACKER = H + 0x1000
VIP_AT, MM_AT, STAKE_AT = H + 0x2000, H + 0x2400, H + 0x2800
USER_AT, DATE_AT, REQUEST_AT = H + 0x3000, H + 0x3100, H + 0x3200
ENTRY_AT, VALUE_AT, OUT = H + 0x4000, H + 0x5000, H + 0x6000
USED = 0x8000
UNTOUCHED = bytes([x.STACK_MARK])

NAN = float("nan")
BASE = (0.00045, 0.00015, 0.0007, 0.0004)
REQ = (0.0004, -0.00001, 0.0006, -0.00001)
POS = (0.0003, 0.0001, 0.0005, 0.0002)
MM_REQ = (0.0004, -0.00002, 0.0006, -0.00002)
# VIP rows: four rates, ntl_cutoff, staking_keep_frac_for_referrer. MM rows: cutoff, add.
VIP = ((*REQ, 0, 1.0), (*POS, 5_000_000_000_000, 0.5))
MM = ((0.005, -0.00002),)
STAKE = ((10.0, 0.05), (NAN, 0.07), (100.0, 0.1))
CUR = 20_000
USER, FF, FE = b"\x11" * 20, b"\xff" * 20, b"\xfe" * 20


def up(value):
    return math.nextafter(value, math.inf)


def down(value):
    return math.nextafter(value, -math.inf)


def keep(discount):
    return tuple(rate * (1.0 - discount) if 0.0 < rate else rate for rate in REQ)


def entry(rates=REQ, level=0.0, date=0, factor=0.25, last=0, active=1):
    """A fee map value: active byte, rates +0x08, level +0x28, trial date +0x70, factor +0x78,
    last trial end +0xc0."""
    return (active, tuple(rates), level, date, factor, last)


# (label, user, disabled byte, map value or None, requested rates, status claimed)
CASES = [
    ("equal rates at level 0 refuse", USER, 0, entry(), REQ, 0x14B),
    ("lane 0 one ulp above passes", USER, 0, entry((up(REQ[0]),) + REQ[1:]), REQ, 0x1A2),
    ("lane 3 one ulp above passes", USER, 0, entry(REQ[:3] + (up(REQ[3]),)), REQ, 0x1A2),
    ("lane 1 one ulp below refuses", USER, 0, entry((REQ[0], down(REQ[1])) + REQ[2:]), REQ, 0x14B),
    ("lane 1 one ulp above passes", USER, 0, entry((REQ[0], up(REQ[1])) + REQ[2:]), REQ, 0x1A2),
    ("NaN current rates refuse", USER, 0, entry((NAN,) * 4), REQ, 0x14B),
    ("a NaN current lane takes the adjusted rate", USER, 0, entry((NAN, REQ[1], up(REQ[2]), REQ[3])), REQ,
     0x1A2),
    ("level 10 passes the NaN row, so the raw request passes", USER, 0, entry(REQ, 10.0), REQ, 0x1A2),
    ("level 10 with the discounted request refuses", USER, 0, entry(keep(0.07), 10.0), REQ, 0x14B),
    ("level 100 keeps the equal last threshold", USER, 0, entry(REQ, 100.0), REQ, 0x1A2),
    ("no entry reads base rates, level 0 and factor 1", USER, 0, None, REQ, 0x1A2),
    ("an inactive entry reads as no entry", USER, 0, entry(REQ, 10.0, active=0), REQ, 0x1A2),
    ("an inactive entry still supplies the last trial end", USER, 0, entry(active=0, last=CUR - 89), REQ, 0x14C),
    ("a trial date refuses with 0x149", USER, 0, entry(BASE, date=5), REQ, 0x149),
    ("disabled with a trial date refuses with 0x14d", USER, 1, entry(BASE, date=5), REQ, 0x14D),
    ("disabled without an entry refuses with 0x14d", USER, 1, None, REQ, 0x14D),
    ("a cooldown one day short refuses with 0x14c", USER, 0, entry(BASE, last=CUR - 89), REQ, 0x14C),
    ("a cooldown of ninety days passes", USER, 0, entry(BASE, last=CUR - 90), REQ, 0x1A2),
    ("a request outside every row refuses with 0x14a", USER, 0, None, BASE, 0x14A),
    ("the MM fallback tuple passes", USER, 0, None, MM_REQ, 0x1A2),
    ("the MM fallback without the VIP cross pair refuses", USER, 0, None, (up(MM_REQ[0]),) + MM_REQ[1:], 0x14A),
    ("the all-ff user reads zeros and its rebate lanes pass", FF, 0, None, REQ, 0x1A2),
    ("the all-fe user ignores its record and positive lanes refuse", FE, 0, entry(BASE), POS, 0x14B),
]

# Byte patterns decoded locally (opcode prefix, register-register form, operation).
LOCAL_FORMS = {b"\x0f\xc6": "shufps", b"\x0f\x50": "movmskps", b"\x66\x0f\x5d": "minpd"}
CMP_PREDICATES = (0, 1, 3, 4)
LOCAL_SITES = {}
SHARED_DECODE = x.decode


def require(condition, label):
    if not condition:
        raise ValueError(label)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def decode_local(read, va):
    raw = bytes(read(va, 8))
    for prefix, op in LOCAL_FORMS.items():
        if raw.startswith(prefix):
            modrm = raw[len(prefix)]
            if modrm >> 6 != 3:
                raise x.EvidenceError("local form needs register operands at %#x" % va)
            size = len(prefix) + 1 + (op == "shufps")
            dst = ("r", modrm >> 3 & 7) if op == "movmskps" else ("x", modrm >> 3 & 7)
            row = x.Insn(va, size, op, dst, ("x", modrm & 7), 16, target=raw[size - 1] if op == "shufps" else None)
            LOCAL_SITES[va] = (raw[:size].hex(), op)
            return row
    row = SHARED_DECODE(read, va)
    if row.op == "cmppd" and row.target not in (2, 5):
        if row.target not in CMP_PREDICATES:
            raise x.EvidenceError("unmodeled packed predicate at %#x" % va)
        LOCAL_SITES[va] = (raw[:row.size].hex(), "cmppd/%d" % row.target)
    return row


def predicate(code, one, two):
    unordered = math.isnan(one) or math.isnan(two)
    return {0: not unordered and one == two, 1: not unordered and one < two,
            3: unordered, 4: unordered or one != two}[code]


class Machine(x.Machine):
    def step_vector(self, row, op):
        if op == "cmppd" and row.target in CMP_PREDICATES:
            left, right, value = self.xmm[row.a[1]], self.vector(row.b), 0
            for shift in (0, 64):
                one, two = x.to_float(left >> shift & x.MASK[8]), x.to_float(right >> shift & x.MASK[8])
                value |= (x.MASK[8] << shift) if predicate(row.target, one, two) else 0
            self.xmm[row.a[1]] = value
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.xmm[row.b[1]]
            lane = lambda v, i: v >> (32 * i) & x.MASK[4]  # noqa: E731
            picks = (lane(left, row.target & 3), lane(left, row.target >> 2 & 3),
                     lane(right, row.target >> 4 & 3), lane(right, row.target >> 6 & 3))
            self.xmm[row.a[1]] = sum(v << (32 * i) for i, v in enumerate(picks))
        elif op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum((value >> (32 * i + 31) & 1) << i for i in range(4)))
        elif op == "minpd":
            # MINPD returns the second operand unless the first is strictly smaller (NaN, equal zeros).
            left, right, value = self.xmm[row.a[1]], self.xmm[row.b[1]], 0
            for shift in (0, 64):
                one, two = left >> shift & x.MASK[8], right >> shift & x.MASK[8]
                value |= (one if x.to_float(one) < x.to_float(two) else two) << shift
            self.xmm[row.a[1]] = value
        else:
            super().step_vector(row, op)


class Run:
    def __init__(self, image, case, patches=None):
        self.label, self.user, self.disabled, self.entry, self.requested, self.claimed = case
        self.trace = []
        self.entry_out = None
        m = Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        mem.statics.update({SLOT_DAYS: MARK_DAYS, SLOT_CHECKED: MARK_CHECKED})
        w = mem.write
        mem.put_bytes(TRACKER, bytes(0x200))
        for offset, rows, at, fmt in ((0x08, VIP, VIP_AT, "<4dQd"), (0x20, MM, MM_AT, "<2d"),
                                      (0x38, STAKE, STAKE_AT, "<2d")):
            w(TRACKER + offset, 8, at)
            w(TRACKER + offset + 8, 8, len(rows))
            for i, row in enumerate(rows):
                mem.put_bytes(at + struct.calcsize(fmt) * i, struct.pack(fmt, *row))
        mem.put_bytes(TRACKER + 0x68, struct.pack("<4d", *BASE))
        w(TRACKER + 0x188, 1, self.disabled)
        mem.put_bytes(USER_AT, self.user)
        w(DATE_AT, 4, CUR)
        mem.put_bytes(REQUEST_AT, bytes(0x60))
        if self.entry:
            active, rates, level, date, factor, last = self.entry
            mem.put_bytes(ENTRY_AT, bytes(0xD0))
            w(ENTRY_AT, 1, active)
            mem.put_bytes(ENTRY_AT + 8, struct.pack("<5d", *rates, level))
            w(ENTRY_AT + 0x70, 4, date)
            w(ENTRY_AT + 0x78, 8, bits(factor))
            w(ENTRY_AT + 0xC0, 4, last)
        self.entry_bytes = mem.bytes_at(ENTRY_AT, 0xD0)
        m.calls.update({LOOKUP: self.on_lookup, CONVERT: self.on_convert, ENTRY: self.on_entry, INSERT: self.on_insert})
        m.slots.update({MARK_DAYS: self.on_days, MARK_CHECKED: self.on_checked})
        self.m = m

    def key(self, address):
        return self.m.memory.bytes_at(address, 20)

    def on_lookup(self, m):
        require(m.regs[x.RDI] == TRACKER + 0xB0 and self.key(m.regs[x.RSI]) == self.user, "lookup arguments")
        self.trace.append("lookup")
        m.regs[x.RAX] = ENTRY_AT if self.entry else 0

    def on_convert(self, m):
        require(m.regs[x.RSI] == REQUEST_AT, "the converter reads the request")
        out = m.regs[x.RDI]
        self.trace.append("convert")
        m.memory.write(out, 2, 0x1A2)
        m.memory.put_bytes(out + 8, struct.pack("<4d", *self.requested))

    def on_days(self, m):
        require(m.regs[x.RSI] & x.MASK[4] == 90, "the cooldown adds 90 days")
        last = m.regs[x.RDI] & x.MASK[4]
        self.trace.append("cooldown %d" % last)
        m.regs[x.RAX] = last + 90

    def on_checked(self, m):
        require(m.regs[x.RSI] & x.MASK[4] == 14 and m.regs[x.RDI] & x.MASK[4] == CUR, "the end adds 14 days to today")
        self.trace.append("end")
        m.regs[x.RAX] = CUR + 14

    def on_entry(self, m):
        require(m.regs[x.RSI] == TRACKER + 0xB0 and self.key(m.regs[x.RDX]) == self.user, "entry arguments")
        self.entry_out = m.regs[x.RDI]
        self.trace.append("entry")

    def on_insert(self, m):
        require(m.regs[x.RDI] == self.entry_out, "the insertion takes the entry")
        self.trace.append("insert")
        m.regs[x.RAX] = VALUE_AT

    def run(self):
        args = {x.RDI: OUT, x.RSI: TRACKER, x.RDX: USER_AT, x.RCX: DATE_AT, x.R8: REQUEST_AT, x.R9: 0}
        require(self.m.run(START, args) == OUT, "returns the output pointer")
        mem = self.m.memory
        require(mem.bytes_at(ENTRY_AT, 0xD0) == self.entry_bytes, "the looked-up value is not written")
        result = {"status": mem.read(OUT, 2), "trace": tuple(self.trace)}
        if "insert" in self.trace:
            result["record"] = {
                "tag": mem.read(VALUE_AT, 8),
                "rates": tuple(mem.read(VALUE_AT + 8 + 8 * k, 8) for k in range(4)),
                "level": mem.read(VALUE_AT + 0x28, 8),
                "words": tuple(mem.read(VALUE_AT + 0x30 + 8 * k, 8) for k in range(8)),
                "end": mem.read(VALUE_AT + 0x70, 4),
                "factor": mem.read(VALUE_AT + 0x78, 8),
                "unwritten": mem.bytes_at(VALUE_AT + 0x74, 4) + mem.bytes_at(VALUE_AT + 0x80, 0x50),
            }
        return result


def run_cases(image, patches=None):
    results = []
    old = x.decode
    x.decode = decode_local
    try:
        for case in CASES:
            run = Run(image, case, patches)
            try:
                result = run.run()
            except (x.Halt, ValueError, x.EvidenceError) as error:
                result = ("stopped", str(error))
            results.append((result, frozenset(run.m.seen)))
    finally:
        x.decode = old
    return results


def current(case):
    """The record start_fee_trial reads: zeros for the special users, the active value, or the
    base default (level 0, factor 1.0)."""
    _, user, _, value, _, _ = case
    if user in (FF, FE):
        return (0.0,) * 4, 0.0, 0.0
    if value and value[0]:
        return value[1], value[2], value[4]
    return BASE, 0.0, 1.0


def stake_discount(level):
    if level != level:
        raise ValueError("stake level is NaN")
    discount = 0.0
    for bps, value in STAKE:
        if bps > level:
            break
        discount = value
    return discount


def expected_record(case):
    """The record the claims predict for a passing case (the Rust model's semantics)."""
    rates, level, factor = current(case)
    multiplier = 1.0 - stake_discount(level)
    adjusted = tuple(rate * multiplier if rate > 0.0 else rate for rate in case[4])
    blended = tuple(old if math.isnan(new) or old < new else new for old, new in zip(rates, adjusted))
    return {"tag": 1, "rates": tuple(map(bits, blended)), "level": bits(level),
            "words": tuple(map(bits, case[4] + tuple(rates))), "end": CUR + 14, "factor": bits(factor),
            "unwritten": UNTOUCHED * 0x54}


def expected_trace(case):
    """Hook order the claims predict: the special users skip the first lookup; 0x149/0x14d stop
    before the converter, 0x14a after it, 0x14c after the cooldown date, 0x14b after the end
    date; a passing case ends with the entry and its insertion."""
    _, user, _, value, _, claimed = case
    trace = () if user in (FF, FE) else ("lookup",)
    if claimed in (0x149, 0x14D):
        return trace
    trace += ("convert",)
    if claimed == 0x14A:
        return trace
    trace += ("lookup",)
    if value and value[5]:
        trace += ("cooldown %d" % value[5],)
    if claimed == 0x14C:
        return trace
    trace += ("end",)
    return trace + (("entry", "insert") if claimed == 0x1A2 else ())


def check_case(case, result):
    label, claimed = case[0], case[5]
    require(isinstance(result, dict), "%s: %s" % (label, result))
    require(result["status"] == claimed, "%s: status %#x" % (label, result["status"]))
    require(result["trace"] == expected_trace(case), "%s: trace %r" % (label, result["trace"]))
    if claimed == 0x1A2:
        require(result["record"] == expected_record(case), "%s: record %r" % (label, result["record"]))


# (address, original byte, replacement, label): each must change some case's output.
CONTROLS = [
    (0x3C187D3, 0x04, 0x05, "lanes 2-3 test max(d, 0) >= 0 (cmpnltpd)"),
    (0x3C187D8, 0x04, 0x05, "lanes 0-1 test max(d, 0) >= 0 (cmpnltpd)"),
    (0x3C187C9, 0x5F, 0x5D, "lanes 0-1 take min(d, 0)"),
    (0x3C187E3, 0x44, 0x45, "cmove inverted"),
    (0x3C187EC, 0x84, 0x85, "0x14b branch inverted"),
    (0x3C18716, 0x77, 0x73, "first stake row inclusive"),
    (0x3C18748, 0x76, 0x72, "stake scan stops on an equal threshold"),
    (0x3C18768, 0x01, 0x05, "positive-rate mask inverted"),
    (0x3C18805, 0x03, 0x00, "blend tests adjusted == adjusted instead of NaN"),
    (0x3C18A45, 0x18, 0x08, "stored factor read from the level slot"),
    (0x3C1846F, 0x95, 0x94, "trial date test inverted"),
    (0x3C186CD, 0x8F, 0x8D, "cooldown inclusive"),
    (0x3C18453, 0x74, 0x75, "active byte test inverted"),
    (0x3C18570, 0x01, 0x00, "VIP cross pair never recorded"),
    (0x3C187DC, 0x88, 0x80, "shufps drops lane 1"),
]

# Instruction text (Capstone 5 style, as decoded by objdump above) of the 0x14b gate.
GATE = [
    (0x3C187B1, "660f285c2460", "movapd xmm3, [rsp+0x60]"),
    (0x3C187B7, "660f28cb", "movapd xmm1, xmm3"),
    (0x3C187BB, "660f5cce", "subpd xmm1, xmm6"),
    (0x3C187BF, "660f28d4", "movapd xmm2, xmm4"),
    (0x3C187C3, "660f5cd5", "subpd xmm2, xmm5"),
    (0x3C187C7, "660f5fc8", "maxpd xmm1, xmm0"),
    (0x3C187CB, "660f5fd0", "maxpd xmm2, xmm0"),
    (0x3C187CF, "660fc2d004", "cmpneqpd xmm2, xmm0"),
    (0x3C187D4, "660fc2c804", "cmpneqpd xmm1, xmm0"),
    (0x3C187D9, "0fc6ca88", "shufps xmm1, xmm2, 0x88"),
    (0x3C187DD, "0f50c1", "movmskps eax, xmm1"),
    (0x3C187E2, "0f44f0", "cmove esi, eax"),
    (0x3C187EB, "0f846b020000", "je 0x3c18a5c"),
    (0x3C18A5C, "66b94b01", "mov cx, 0x14b"),
]


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def static_facts(image):
    facts = []
    require(image.exact_fde(START) == (START, END), "start_fee_trial FDE")
    facts.append("FDE %#x..%#x (%d B)" % (START, END, END - START))
    for va, hexbytes, text in GATE:
        data = bytes.fromhex(hexbytes.replace(" ", ""))
        require(raw(image, va, len(data)) == data, "gate bytes at %#x (%s)" % (va, text))
        facts.append("%#x %s" % (va, text))
    relative = image.relative()
    require(relative.get(SLOT_DAYS) == DAYS_FN and relative.get(SLOT_CHECKED) == CHECKED_FN, "date slot RELA")
    require(image.exact_fde(DAYS_FN) == (DAYS_FN, 0x1506A2A), "NaiveDate + Days FDE")
    require(image.exact_fde(CHECKED_FN) == (CHECKED_FN, 0x16292FC), "checked add FDE")
    require(raw(image, PANIC_TEXT, 0x22) == b"`NaiveDate + TimeDelta` overflowed", "panic text")
    path, line, column = image.location(PANIC_LOCATION, relative)
    require(path.endswith("chrono/src/naive/date/mod.rs") and (line, column) == (1909, 38), "panic location")
    facts.append("slots %#x -> %#x, %#x -> %#x; overflow panic %s:%d:%d" % (
        SLOT_DAYS, DAYS_FN, SLOT_CHECKED, CHECKED_FN, path[path.index("chrono"):], line, column))
    # The linked-user store run (0x3c188b0..0x3c1891b) and the caller's (0x3c189e0..0x3c18a4b)
    # read the same stack slots into the same value offsets: byte-identical instructions.
    linked, caller = raw(image, 0x3C188B0, 0x6B), raw(image, 0x3C189E0, 0x6B)
    require(linked == caller, "linked and caller stores are identical")
    facts.append("linked-user stores 0x3c188b0..0x3c1891b equal the caller's 0x3c189e0..0x3c18a4b (107 B)")
    return facts


def tsv(results):
    """Inputs and interpreted outputs as binary64 bit patterns (hex)."""
    h = "%016x".__mod__
    lines = ["# RE-004-node115-fee-trial-gate-115: node #115 start_fee_trial 0x3c18390 interpreted by verify.py",
             "# base: 4 rates; vip: 4 rates, ntl_cutoff, keep; mm: cutoff, add; stake: bps, discount",
             "# case: label, user, disabled, active ('-' = no value), rates x4, level, trial date, factor,"
             " last end, requested x4, today, status, then for 0x1a2 the written value: rates x4, level,"
             " words x8, end, factor",
             "base\t" + "\t".join(h(bits(v)) for v in BASE)]
    lines += ["vip\t" + "\t".join([h(bits(v)) for v in row[:4]] + [str(row[4]), h(bits(row[5]))]) for row in VIP]
    lines += ["mm\t" + "\t".join(h(bits(v)) for v in row) for row in MM]
    lines += ["stake\t" + "\t".join(h(bits(v)) for v in row) for row in STAKE]
    for case, (result, _) in zip(CASES, results):
        label, user, disabled, value, requested, _ = case
        fields = ["case", label, user.hex(), str(disabled)]
        if value:
            active, rates, level, date, factor, last = value
            fields += [str(active)] + [h(bits(v)) for v in rates] + [h(bits(level)), str(date), h(bits(factor)),
                                                                     str(last)]
        else:
            fields += ["-"] * 9
        fields += [h(bits(v)) for v in requested] + [str(CUR), "%x" % result["status"]]
        if result["status"] == 0x1A2:
            record = result["record"]
            fields += [h(v) for v in record["rates"]] + [h(record["level"])] + [h(v) for v in record["words"]]
            fields += [str(record["end"]), h(record["factor"])]
        lines.append("\t".join(fields))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    facts = static_facts(image)
    LOCAL_SITES.clear()
    results = run_cases(image)
    for case, (result, _) in zip(CASES, results):
        check_case(case, result)
    seen = set().union(*(s for _, s in results))
    old = x.decode
    x.decode = decode_local
    try:
        body = x.decode_range(image, START, END)
    finally:
        x.decode = old
    gate = [row for row in body if 0x3C186E9 <= row.va < 0x3C187F1]
    require(all(row.va in seen for row in gate), "every gate instruction is interpreted")
    require(0x3C18A5C in seen, "the 0x14b exit is interpreted")
    # Sites of the unmutated runs only; the controls below decode patched bytes.
    local = dict(LOCAL_SITES)
    sites = {op for _, op in local.values()}
    require(sites == {"cmppd/1", "cmppd/3", "cmppd/4", "shufps", "movmskps", "minpd"}, "local sites %r" % sites)
    base = [r for r, _ in results]
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated = [r for r, _ in run_cases(image, {address: replacement})]
        require(mutated != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(results)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    statuses = {}
    for case in CASES:
        statuses["%#x" % case[5]] = statuses.get("%#x" % case[5], 0) + 1
    return {
        "target_sha256": SHA,
        "function": "%#x..%#x" % (START, END),
        "instructions": len(body),
        "interpreted_instructions": sum(row.va in seen for row in body),
        "gate_instructions": len(gate),
        "cases": len(CASES),
        "statuses": statuses,
        "local_sites": sorted("%#x %s" % (va, op) for va, (_, op) in local.items()),
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "static_facts": facts,
        "outputs_sha256": hashlib.sha256(repr(base).encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
