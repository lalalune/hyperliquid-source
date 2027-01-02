#!/usr/bin/env python3
"""RE-004 #3913: interpret the node #115 open-order caps 0x5495210, 0x5495680 and 0x2a82220.

Reads the pinned ELF only; the binary is never executed. The shared offline interpreter
tools/x86_115.py walks each cap from its entry to its return on hand-built state. Boundaries:

* the count map lookups (0x4ef4480 on state + 0x968 / + 0x14d8; 0x2a8a770 on the state itself) and the
  perp (0x4716be0, rdi = venue + 0x60) and spot (0x4716cc0, rdi = state + 0x3f0) row lookups are hooks
  that check their arguments, return a row in the heap fixture or null, and append to a trace;
* the flat-cap predicate (GOT slot 0x64e5ae8 -> 0x421a520) runs as target code;
* the overflow hook (GOT slot 0x64e4ea8) records the call and returns;
* lazily built default rows (count row via slot 0x64e71a8, perp 0x64fda80, spot 0x64fd958) are
  zero rows whose Once words read as complete.

    python3 research/work-items/RE-004-node115-open-order-cap-emulation-115/verify.py [--write]

--write regenerates cases.tsv, the vectors read by src/node115-fees/tests/open_order_cap_emulation.rs.
Without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PASS_HEAD, REJECT_HEAD = 0x800000000000001B, 0x8000000000000018
U64 = (1 << 64) - 1

COUNT_SLOT, PREDICATE_SLOT, OVERFLOW_SLOT = 0x64E71A8, 0x64E5AE8, 0x64E4EA8
PREDICATE_FN = 0x421A520
PERP_LOOKUP, SPOT_LOOKUP, COUNT_MAP_LOOKUP, COUNT_ROW_LOOKUP = 0x4716BE0, 0x4716CC0, 0x4EF4480, 0x2A8A770
PERP_DEFAULT, SPOT_DEFAULT = 0x64FDA80, 0x64FD958
PERP_ONCE, SPOT_ONCE = 0x64FDAF8, 0x64FD9A8
ALL_ONES_MASK = 0x453B70

# entry -> (start, end, perp list offset, perp length offset, count map offset or None for the out-of-line lookup)
ENTRIES = {
    0x5495210: (0x5495671, 0x7C8, 0x7D0, 0x968),
    0x5495680: (0x5495AE1, 0x1338, 0x1340, 0x14D8),
    0x2A82220: (0x2A825B2, 0x7C8, 0x7D0, None),
}
SPOT_MAP_OFFSET = 0x3F0
VENUE_STRIDE, VENUE_MAP = 0x510, 0x60

H = x.HEAP_BASE
STATE, VENUES, REQUEST, OBJECT, AGENT, OUT = H + 0x1000, H + 0x8000, H + 0x3000, H + 0x3200, H + 0x3400, H + 0x3800
COUNT_ROW, DEFAULT_COUNT, PERP_ROWS, SPOT_ROW = H + 0x4000, H + 0x4800, H + 0x5000, H + 0x6000
USED = 0xA000
MARK_PREDICATE, MARK_OVERFLOW = x.MARK_BASE + 0x100, x.MARK_BASE + 0x200

FLAT = [bytes.fromhex(v) for v in (
    "010461c14e146ac35fe42271bdc1134ee31c703a", "31ca8395cf837de08b24da3f660e77761dfb974b",
    "768484f7e2ebb675c57838366c02ae99ba2a9b08", "c64cc00b46101bd40aa1c3121195e85c0b0918d8",
    "07bed5c08306e026797e5ea93c293abc5673c2ad", "93e2551d821dda1080a372f0b04b86468320333d",
    "a15099a30bbf2e68942d6f4c43d70d04faeab0a0", "dfc24b077bc1425ad1dea75bcb6f8158e10df303")]
USER, OTHER, FF = b"\x11" * 20, b"\x22" * 20, b"\xff" * 20
FFFE = b"\xff" * 19 + b"\xfe"

# kind: ("one", bypass, reject) object +0xb8 / +0xa0; ("two",); ("other", flag +0x31, tag +0x19)
ONE, TWO = lambda b=0, r=0: ("one", b, r), ("two", 0, 0)  # noqa: E731
OTH = lambda f=0, t=2: ("other", f, t)  # noqa: E731
BIG = U64
# (label, user, count, kind, perp rows per venue [(scaled, raw) or None], spot (scaled, raw) or None)
CASES = [
    ("no count row reads as zero and passes", USER, None, OTH(), [(BIG, 0)], None),
    ("no count row passes for the all-ones user", FF, None, TWO, [None], None),
    ("count 999 passes before any lookup", USER, 999, OTH(), [None], None),
    ("count 1000, no volume: limit 1000 rejects", USER, 1000, OTH(), [None], None),
    ("count 1000 with 500M scaled: limit 1001 passes", USER, 1000, OTH(), [(500_000_000, 0)], None),
    ("count 1001 with 500M scaled rejects", USER, 1001, OTH(), [(500_000_000, 0)], None),
    ("499999999 scaled stays at limit 1000", USER, 1000, OTH(), [(499_999_999, 0)], None),
    ("raw volume alone does not raise the cap", USER, 1000, OTH(), [(0, 500_000_000)], None),
    ("scaled u64::MAX caps the bonus: 4999 passes", USER, 4999, OTH(), [(BIG, 0)], None),
    ("scaled u64::MAX caps the bonus: 5000 rejects", USER, 5000, OTH(), [(BIG, 0)], None),
    ("two venues add: 2.5G scaled gives limit 1005", USER, 1004, OTH(), [(1_000_000_000, 0), (1_500_000_000, 0)], None),
    ("two venues add: 2.5G scaled, 1005 rejects", USER, 1005, OTH(), [(1_000_000_000, 0), (1_500_000_000, 0)], None),
    ("the second venue alone counts", USER, 1001, OTH(), [None, (1_000_000_000, 0)], None),
    ("three venues, the last holds the row", USER, 1002, OTH(), [None, None, (1_000_000_000, 7)], None),
    ("spot scaled adds to perp scaled", USER, 1001, OTH(), [(250_000_000, 0)], (250_000_000, 0)),
    ("spot scaled alone", USER, 1001, OTH(), [None], (500_000_000, 0)),
    ("spot raw alone does not raise the cap", USER, 1000, OTH(), [None], (0, 500_000_000)),
    ("no venues, spot scaled", USER, 1001, OTH(), [], (500_000_000, 0)),
    ("perp scaled sum saturates and reports", USER, 4999, OTH(), [(BIG, 0), (5, 0)], None),
    ("perp raw sum saturates and reports", USER, 1000, OTH(), [(0, BIG), (0, 9)], None),
    ("spot scaled saturates and reports", USER, 5000, OTH(), [(BIG, 0)], (1, 0)),
    ("spot raw saturates and reports", USER, 1000, OTH(), [(0, BIG)], (0, 1)),
    ("every sum saturates", USER, 5000, OTH(), [(BIG, BIG), (BIG, BIG)], (BIG, BIG)),
    ("flat-cap user 0 passes at 9999", FLAT[0], 9999, OTH(), [None], None),
    ("flat-cap user 0 rejects at 10000", FLAT[0], 10000, OTH(), [None], None),
    ("flat-cap user ignores volume", FLAT[3], 9999, OTH(), [(BIG, 0)], None),
    ("flat-cap user 7 rejects at 10000", FLAT[7], 10000, OTH(), [(BIG, 0)], None),
    ("a user one byte off the flat table gets the volume limit", FLAT[0][:19] + b"\x3b", 1000, OTH(), [None], None),
    ("all-ones user passes at any count", FF, 50_000, OTH(), [None], None),
    ("all-ones user passes under kind two", FF, 50_000, TWO, [None], None),
    ("a user one byte off all-ones does not pass", FFFE, 1000, OTH(), [None], None),
    ("kind one bypass passes", USER, 2000, ONE(1, 0), [None], None),
    ("kind one bypass beats the reject flag", USER, 2000, ONE(1, 1), [None], None),
    ("kind one reject flag rejects", USER, 1000, ONE(0, 1), [(BIG, 0)], None),
    ("kind one plain takes the volume limit: reject", USER, 1000, ONE(), [None], None),
    ("kind one plain takes the volume limit: pass", USER, 1000, ONE(), [(500_000_000, 0)], None),
    ("kind one plain, flat-cap user", FLAT[1], 9999, ONE(), [None], None),
    ("kind two rejects at 1000", USER, 1000, TWO, [(BIG, 0)], None),
    ("kind two below 1000 passes", USER, 999, TWO, [None], None),
    ("kind two never takes the flat cap", FLAT[2], 1000, TWO, [None], None),
    ("other with the reduce flag rejects", USER, 1000, OTH(1, 2), [(BIG, 0)], None),
    ("other with tag 3 rejects", USER, 1000, OTH(0, 3), [(BIG, 0)], None),
    ("other with tag 0 rejects", USER, 1000, OTH(0, 0), [(BIG, 0)], None),
    ("other with tag 2 takes the volume limit", USER, 1000, OTH(0, 2), [(BIG, 0)], None),
    ("other with the reduce flag and a flat-cap user rejects", FLAT[4], 1000, OTH(1, 2), [None], None),
    ("other user 0x22 at limit", OTHER, 1000, OTH(), [None], None),
]

# One-byte code mutations, each of which must change some interpreted output. 0x5495680 is the
# 0x5495210 body moved up by 0x470 (every control below was found at the same offset in both).
CONTROLS_5495210 = [
    (0x54952AA, 0x82, 0x83, "count below 1000 test inverted"),
    (0x54955C4, 0xE8, 0xE9, "count threshold 1001 (row found)"),
    (0x54955C9, 0x83, 0x82, "row-found count test inverted"),
    (0x549528C, 0x85, 0x84, "row-found test inverted"),
    (0x54952BF, 0x75, 0x74, "kind one bypass test inverted"),
    (0x54952E6, 0x74, 0x75, "all-ones test inverted"),
    (0x54952EC, 0x84, 0x85, "kind two test inverted"),
    (0x5495301, 0x74, 0x75, "kind one reject test inverted"),
    (0x549531A, 0x85, 0x84, "reduce flag test inverted"),
    (0x5495324, 0x85, 0x84, "tag test inverted"),
    (0x549533C, 0x85, 0x84, "flat-cap test inverted"),
    (0x54953DF, 0x50, 0x58, "perp lane reads raw instead of scaled"),
    (0x5495512, 0x40, 0x48, "spot lane reads raw instead of scaled"),
    (0x5495549, 0xA0, 0xA1, "bonus cap 4001"),
    (0x5495554, 0xE8, 0xE9, "base limit 1001"),
    (0x5495384, 0x10, 0x11, "venue stride 0x511"),
    (0x549538B, 0x60, 0x61, "venue map offset 0x61"),
    (0x5495569, 0x42, 0x43, "limit compare inverted"),
    (0x549552F, 0x08, 0x09, "scaled divisor shifted by 9"),
    (0x5495538, 0x44, 0x45, "reciprocal constant high byte changed"),
    (0x5495540, 0x0B, 0x0A, "post-multiply shift 10"),
    (0x54953EA, 0x72, 0x73, "perp raw overflow test inverted"),
    (0x54953F3, 0x82, 0x83, "perp scaled overflow test inverted"),
    (0x549551E, 0x82, 0x83, "spot scaled overflow test inverted"),
    (0x5495527, 0x87, 0x86, "spot raw overflow test inverted"),
]
CONTROLS_2A82220 = [
    (0x2A8227E, 0xE8, 0xE9, "count threshold 1001"),
    (0x2A82282, 0x73, 0x72, "count below 1000 test inverted"),
    (0x2A8229A, 0x75, 0x74, "kind one bypass test inverted"),
    (0x2A822C0, 0x74, 0x75, "all-ones test inverted"),
    (0x2A822C5, 0x74, 0x75, "kind two test inverted"),
    (0x2A822D7, 0x74, 0x75, "kind one reject test inverted"),
    (0x2A822FD, 0x75, 0x74, "reduce flag test inverted"),
    (0x2A82303, 0x75, 0x74, "tag test inverted"),
    (0x2A82316, 0x85, 0x84, "flat-cap test inverted"),
    (0x2A823AE, 0x50, 0x58, "perp lane reads raw instead of scaled"),
    (0x2A824D1, 0x40, 0x48, "spot lane reads raw instead of scaled"),
    (0x2A82508, 0xA0, 0xA1, "bonus cap 4001"),
    (0x2A82513, 0xE8, 0xE9, "base limit 1001"),
    (0x2A82357, 0x10, 0x11, "venue stride 0x511"),
    (0x2A8235E, 0x60, 0x61, "venue map offset 0x61"),
    (0x2A82525, 0x42, 0x43, "limit compare inverted"),
    (0x2A824EE, 0x08, 0x09, "scaled divisor shifted by 9"),
    (0x2A824F7, 0x44, 0x45, "reciprocal constant high byte changed"),
    (0x2A824FF, 0x0B, 0x0A, "post-multiply shift 10"),
]
CONTROLS = {
    0x5495210: CONTROLS_5495210,
    0x5495680: [(a + 0x470, o, r, l) for a, o, r, l in CONTROLS_5495210],
    0x2A82220: CONTROLS_2A82220,
}

SLOT_FACTS = []


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Run:
    def __init__(self, image, entry, case, patches=None):
        self.entry = entry
        self.label, self.user, self.count, self.kind, self.perp, self.spot = case
        self.trace, self.overflows = [], 0
        end, venues_at, length_at, count_map = ENTRIES[entry]
        self.count_map, self.venues_at = count_map, venues_at
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        self.m = m
        mem.statics.update({
            COUNT_SLOT: DEFAULT_COUNT, PREDICATE_SLOT: PREDICATE_FN, OVERFLOW_SLOT: MARK_OVERFLOW,
            PERP_ONCE: 0, SPOT_ONCE: 0,
        })
        for at in (PERP_DEFAULT + 0x50, PERP_DEFAULT + 0x58, SPOT_DEFAULT + 0x40, SPOT_DEFAULT + 0x48):
            mem.statics[at] = 0
        m.real = frozenset({PREDICATE_FN})
        mem.put_bytes(STATE, bytes(0x1800))
        mem.put_bytes(VENUES, bytes(VENUE_STRIDE * 4))
        mem.write(STATE + venues_at, 8, VENUES)
        mem.write(STATE + length_at, 8, len(self.perp))
        mem.put_bytes(DEFAULT_COUNT, bytes(0x80))  # count 0, Once word at +0x40 complete
        mem.put_bytes(COUNT_ROW, bytes(0x80))
        mem.write(COUNT_ROW + 0x20, 8, self.count or 0)
        for index, row in enumerate(self.perp):
            at = PERP_ROWS + 0x100 * index
            mem.put_bytes(at, bytes(0x100))
            if row:
                mem.write(at + 0x50, 8, row[0])
                mem.write(at + 0x58, 8, row[1])
        mem.put_bytes(SPOT_ROW, bytes(0x100))
        if self.spot:
            mem.write(SPOT_ROW + 0x40, 8, self.spot[0])
            mem.write(SPOT_ROW + 0x48, 8, self.spot[1])
        # request: byte 0 is the kind; kind 1 holds an object pointer at +8 whose +0xc8 is the user,
        # any other kind holds the user at +1 and (kind 0 only) an order pointer at +0x18.
        mem.put_bytes(REQUEST, bytes(0x60))
        mem.put_bytes(OBJECT, bytes(0x100))
        mem.put_bytes(AGENT, bytes(0x40))
        kind = self.kind
        if kind[0] == "one":
            mem.write(REQUEST, 1, 1)
            mem.write(REQUEST + 8, 8, OBJECT)
            mem.put_bytes(OBJECT + 0xC8, self.user)
            mem.write(OBJECT + 0xB8, 1, kind[1])
            mem.write(OBJECT + 0xA0, 1, kind[2])
        elif kind[0] == "two":
            mem.write(REQUEST, 1, 2)
            mem.put_bytes(REQUEST + 1, self.user)
        else:
            mem.write(REQUEST, 1, 0)
            mem.put_bytes(REQUEST + 1, self.user)
            mem.write(REQUEST + 0x18, 8, AGENT)
            mem.write(AGENT + 0x31, 1, kind[1])
            mem.write(AGENT + 0x19, 1, kind[2])
        mem.put_bytes(OUT, bytes(24))
        m.slots[MARK_OVERFLOW] = self.on_overflow
        m.calls.update({PERP_LOOKUP: self.on_perp, SPOT_LOOKUP: self.on_spot})
        m.calls[COUNT_MAP_LOOKUP if count_map is not None else COUNT_ROW_LOOKUP] = self.on_count
        # The predicate slot holds the target function itself; the call through it runs target code.

    def key(self, at):
        return self.m.memory.bytes_at(at, 20)

    def on_count(self, m):
        want = STATE + self.count_map if self.count_map is not None else STATE
        require(m.regs[x.RDI] == want, "count lookup map argument %#x" % m.regs[x.RDI])
        require(self.key(m.regs[x.RSI]) == self.user, "count lookup key")
        self.trace.append("count")
        m.regs[x.RAX] = COUNT_ROW if self.count is not None else (DEFAULT_COUNT if self.count_map is None else 0)

    def on_perp(self, m):
        index, rest = divmod(m.regs[x.RDI] - VENUES - VENUE_MAP, VENUE_STRIDE)
        require(rest == 0 and 0 <= index < len(self.perp), "perp lookup map argument %#x" % m.regs[x.RDI])
        require(self.key(m.regs[x.RSI]) == self.user, "perp lookup key")
        self.trace.append("perp%d" % index)
        m.regs[x.RAX] = PERP_ROWS + 0x100 * index if self.perp[index] else 0

    def on_spot(self, m):
        require(m.regs[x.RDI] == STATE + SPOT_MAP_OFFSET, "spot lookup map argument")
        require(self.key(m.regs[x.RSI]) == self.user, "spot lookup key")
        self.trace.append("spot")
        m.regs[x.RAX] = SPOT_ROW if self.spot else 0

    def on_overflow(self, m):
        require(m.regs[x.RDI] == 0, "overflow kind")
        self.overflows += 1
        self.trace.append("ovf@%x" % m.regs[x.RSI])

    def run(self):
        args = {x.RDI: OUT, x.RSI: STATE, x.RDX: REQUEST}
        require(self.m.run(self.entry, args) == OUT, "returns the output pointer")
        mem = self.m.memory
        return {"head": mem.read(OUT, 8), "trace": tuple(self.trace), "overflows": self.overflows}


def sat(a, b):
    if a < 0 or b < 0:
        raise ValueError("sat() operands must be u64")
    return min(a + b, U64), a + b > U64


def expected(case):
    """The Rust model's semantics (src/node115-fees/src/vlm.rs `check_open_order_cap`)."""
    _, user, count, kind, perp, spot = case
    count = count or 0
    trace = ["count"]
    if count < 1000:
        return PASS_HEAD, trace, 0
    if kind[0] == "one" and kind[1]:
        return PASS_HEAD, trace, 0
    if user == FF:
        return PASS_HEAD, trace, 0
    if kind[0] == "two" or (kind[0] == "one" and kind[2]) or (kind[0] == "other" and (kind[1] or kind[2] != 2)):
        return REJECT_HEAD, trace, 0
    if user in FLAT:
        limit, events = 10_000, 0
    else:
        scaled = raw = events = 0
        for index, row in enumerate(perp):
            trace.append("perp%d" % index)
            if row:
                scaled, o1 = sat(scaled, row[0])
                raw, o2 = sat(raw, row[1])
                events += o1 + o2
        trace.append("spot")
        if spot:
            scaled, o1 = sat(scaled, spot[0])
            raw, o2 = sat(raw, spot[1])
            events += o1 + o2
        limit = 1000 + min(scaled // 500_000_000, 4000)
    return (PASS_HEAD if count < limit else REJECT_HEAD), trace, events


def run_cases(image, entry, patches=None):
    out = []
    for case in CASES:
        run = Run(image, entry, case, patches)
        try:
            result = run.run()
        except (x.Halt, ValueError, x.EvidenceError) as error:
            result = ("stopped", str(error))
        out.append((result, frozenset(run.m.seen)))
    return out


def check_case(entry, case, result):
    label = "%#x: %s" % (entry, case[0])
    require(isinstance(result, dict), "%s: %s" % (label, result))
    head, trace, events = expected(case)
    require(result["head"] == head, "%s: head %#x" % (label, result["head"]))
    require(result["overflows"] == events, "%s: overflows %d vs %d" % (label, result["overflows"], events))
    lookups = [t for t in result["trace"] if not t.startswith("ovf")]
    require(lookups == trace, "%s: lookups %r vs %r" % (label, lookups, trace))


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def static_facts(image):
    facts = []
    for entry, (end, *_rest) in ENTRIES.items():
        require(image.exact_fde(entry) == (entry, end), "FDE %#x" % entry)
        facts.append("FDE %#x..%#x (%d B)" % (entry, end, end - entry))
    require(raw(image, ALL_ONES_MASK, 16) == b"\xff" * 4 + bytes(12), "all-ones mask constant")
    facts.append("%#x holds ff ff ff ff then 12 zero bytes (the user == [0xff; 20] test)" % ALL_ONES_MASK)
    relative = image.relative()
    require(relative.get(PREDICATE_SLOT) == PREDICATE_FN, "predicate slot RELA")
    require(image.exact_fde(PREDICATE_FN)[0] == PREDICATE_FN, "predicate FDE")
    facts.append("slot %#x -> %#x (flat-cap predicate, interpreted as target code)" % (PREDICATE_SLOT, PREDICATE_FN))
    require(relative.get(COUNT_SLOT) == 0x64FD9B0, "count default slot RELA")
    facts.append("slot %#x -> 0x64fd9b0 (lazy default count row, Once word at +0x40)" % COUNT_SLOT)
    return facts


def tsv(results_by_entry):
    h = "%x".__mod__
    lines = ["# RE-004-node115-open-order-cap-emulation-115: node #115 open-order caps interpreted by verify.py",
             "# case: entry, label, user, count, kind, a, b, perp rows (scaled:raw or -;), spot (scaled:raw or -),"
             " head, overflow events, lookup trace"]
    for entry, results in results_by_entry.items():
        for case, (result, _) in zip(CASES, results):
            label, user, count, kind, perp, spot = case
            perps = ";".join("%d:%d" % row if row else "-" for row in perp) or "none"
            lines.append("\t".join([
                "case", h(entry), label, user.hex(), "-" if count is None else str(count), kind[0], str(kind[1]), str(kind[2]), perps,
                "%d:%d" % spot if spot else "-", h(result["head"]), str(result["overflows"]),
                ",".join(t for t in result["trace"] if not t.startswith("ovf"))]))
    return "\n".join(lines) + "\n"


def mutated_controls(image):
    detected = []
    for entry, controls in CONTROLS.items():
        base = [r for r, _ in run_cases(image, entry)]
        for address, original, replacement, label in controls:
            require(raw(image, address, 1)[0] == original, "control byte %#x is %#x" % (address, raw(image, address, 1)[0]))
            mutated = [r for r, _ in run_cases(image, entry, {address: replacement})]
            require(mutated != base, "control not detected: %s at %#x" % (label, address))
            detected.append("%#x %s" % (address, label))
    return detected


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    facts = static_facts(image)
    results_by_entry, seen = {}, {}
    for entry in ENTRIES:
        results = run_cases(image, entry)
        for case, (result, _) in zip(CASES, results):
            check_case(entry, case, result)
        results_by_entry[entry] = results
        seen[entry] = set().union(*(s for _, s in results))
    coverage = {}
    for entry, (end, *_rest) in ENTRIES.items():
        body = x.decode_range(image, entry, end)
        coverage["%#x" % entry] = "%d of %d instructions" % (sum(row.va in seen[entry] for row in body), len(body))
    detected = mutated_controls(image)
    text = tsv(results_by_entry)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    heads = {}
    for results in results_by_entry.values():
        for result, _ in results:
            heads["%#x" % result["head"]] = heads.get("%#x" % result["head"], 0) + 1
    return {
        "target_sha256": SHA,
        "entries": ["%#x" % e for e in ENTRIES],
        "cases_per_entry": len(CASES),
        "heads": heads,
        "coverage": coverage,
        "controls_detected": "%d" % len(detected),
        "controls": detected,
        "static_facts": facts,
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
