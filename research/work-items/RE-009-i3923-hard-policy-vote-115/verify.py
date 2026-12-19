#!/usr/bin/env python3
"""RE-009 #3923: VoteGlobalAction::SetHardPolicy (vote word 113, `XX`) in the three node #115 vote_global.rs handlers.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed.

1. Static anchors: the handler jump tables send word 113 to one arm per handler, the arm calls one setter, the
   SetHardPolicy sequence decoder 0x1870f80 writes word 113 with n at +0x38, q at +8 and i at +0x20, and the
   layout-A setter 0x2bf2a60 is an instruction-for-instruction twin of 0x54cf1b0.
2. The three SignatureTrackerName identifier visitors run from target bytes on every one-byte name and some others.
3. The three handlers run from entry to return on word-113 votes, with the target's own text parser 0x421e4e0 (and
   0x43099f0 / 0x5c44b40 below it); the setter is a hook that records its arguments. Every row must equal the
   composition "length check, 0x421e4e0 run alone, caller clamp", and the three handlers must agree.
4. The three setters run with their dispatcher as a hook: where each selector stores the pair.

Without --write the derived files must equal the committed oracle.tsv, summary.json and mutants.tsv.
src/exchange/tests/hard_policy_emulated.rs replays oracle.tsv on the Rust model.

    python3 -B research/work-items/RE-009-i3923-hard-policy-vote-115/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TEXT = ROOT / "research/work-items/RE-010-node115-reserve-vote-text/verify.py"
TEXT_SHA256 = "7b054edf0da6a559cd9cb8c3f8a036839f0a66feeed086b4663513492f0e2f6c"


def load_text():
    data = TEXT.read_bytes()
    if hashlib.sha256(data).hexdigest() != TEXT_SHA256:
        raise SystemExit("reserve-vote-text verify.py digest changed: %s" % hashlib.sha256(data).hexdigest())
    spec = importlib.util.spec_from_file_location("reserve_vote_text115", TEXT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


T = load_text()
words, OK = T.words, 0x1A2

ORACLE, SUMMARY, MUTANTS = HERE / "oracle.tsv", HERE / "summary.json", HERE / "mutants.tsv"
WORD = 113                                   # action-wire `113 => XX(UpperXx)`; table index WORD - 20
# layout: handler, jump table, arm, setter call site, setter, dispatcher, selector-1 collector
LAYOUTS = {
    "B": (0x538CD30, 0x92246C, 0x538D228, 0x538D39D, 0x54CF1B0, 0x54CAE80, 0x5B97860),
    "C": (0x5397B50, 0x9226B4, 0x5398048, 0x53981BD, 0x54CF3C0, 0x54CA6B0, 0x5B97860),
    "A": (0x28CD7A0, 0x5FC024, 0x28CDC9C, 0x28CDE11, 0x2BF2A60, 0x2BEECD0, 0x234D370),
}
WRAP, PARSE_SLOT, ALLOC_SLOT, DEALLOC_SLOT = 0x421E4E0, 0x64E6AF0, 0x64DF480, 0x64DF4A0
SIGNED, UNSIGNED = 0x63F0160, 0x63F00D0      # i128 / u128 to binary64 (RE-002-node115-uint-float-source)
DECODER = 0x1870F80
DECODER_STORES = {  # instruction address: (bytes, what it stores)
    0x18710E8: ("48c70371000000", "word 0x71 at +0"), 0x18710F3: ("40886b38", "name byte at +0x38"),
    0x18710D7: ("4c897308", "first string capacity at +8"), 0x18710E0: ("48894b10", "first string pointer at +0x10"),
    0x18710E4: ("4c897b18", "first string length at +0x18"), 0x18710EF: ("48894320", "second string capacity at +0x20"),
    0x18710D3: ("0f114328", "second string pointer and length at +0x28")}
# name visitor, its VARIANTS array, the success byte, the unknown_variant callee
VISITORS = ((0x2882620, 0x643FAF8, 0x00, 0x2CF1360), (0x4691B40, 0x6492818, 0x09, 0x2F7FEF0),
            (0x5359670, 0x64A78E8, 0x09, 0x47D2D80))
LOSSY_SLOT = 0x64DF640
NAMES = "dvla"                               # SignatureTrackerName in action-wire order D, V, L, A
VOTE, OUT, STATE = T.VOTE, T.OUT, T.STATE
MAX_LEN = 100
MARK = 0xE7770000


def f2b(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def b2f(b):
    return struct.unpack("<d", struct.pack("<Q", b))[0]


class Rig(T.Rig):
    below = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.slots.update({SIGNED: self.signed, UNSIGNED: self.unsigned})
        for lay in LAYOUTS.values():
            self.calls[lay[4]] = self.setter
        if Rig.below is None:
            Rig.below = T.closure(image, (WRAP,), {*self.slots, *self.calls, T.UNWIND})
        self.real = self.real | Rig.below
        self.step_limit = 400000

    def signed(self, m):
        v = m.regs[x.RDI] | m.regs[x.RSI] << 64
        m.xmm_result = x.to_bits(float(v - (1 << 128) * (v >> 127)))

    def unsigned(self, m):
        m.xmm_result = x.to_bits(float(m.regs[x.RDI] | m.regs[x.RSI] << 64))

    def setter(self, m):
        self.got.append((m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.xmm[0] & x.MASK[8], m.xmm[1] & x.MASK[8]))

    def handler(self, entry, n, q, i):
        """Run one handler on a word-113 vote; returns (status, detail, setter call or None)."""
        self.begin()
        self.got = []
        kept = set(self.live)
        self.memory.put_bytes(VOTE, words(WORD) + self.string(q) + self.string(i) + bytes([n]) + bytes(7))
        self.memory.put_bytes(OUT, bytes(0x70))
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        self.finish(kept)
        status = self.memory.read(OUT, 2)
        if status == OK:
            if len(self.got) != 1 or self.got[0][0] != STATE:
                raise x.Halt("success without exactly one setter call on S")
            return status, None, self.got[0][1:]
        if self.got:
            raise x.Halt("setter called on a refused vote")
        detail = self.memory.read(OUT + 0x18, 8) if status == 0x158 else None
        return status, detail, None

    def wrapper(self, q):
        """0x421e4e0 alone on one String: ('ok', bits) or ('err', status)."""
        self.begin()
        self.memory.put_bytes(VOTE, self.string(q))
        kept = set(self.live)
        self.memory.put_bytes(OUT, bytes(0x70))
        self.run(WRAP, {x.RDI: OUT, x.RSI: VOTE})
        if set(self.live) != kept:
            raise x.Halt("the wrapper changed the live blocks")
        status = self.memory.read(OUT, 2)
        return ("ok", self.memory.read(OUT + 8, 8)) if status == OK else ("err", status)


# ---- the model the handler rows must equal -------------------------------------------------------------------------

def clamp(q_bits, i_bits, variant=None):
    """Caller clamp at 0x538d337..0x538d398 (RE-009-i3923-hash-signature-threshold-dispatch-115), bit for bit."""
    one = f2b(1.0)
    if (q_bits & ~(1 << 63)) > 0x7FEFFFFFFFFFFFFF:
        first = one
    elif variant == "no_clamp":
        first = q_bits
    else:
        q = b2f(q_bits)
        low = f2b(0.0) if 0.0 > q else q_bits                  # maxsd(0.0, q): q unless 0.0 > q, so -0.0 stays
        cap = f2b(1.0 if variant == "cap_one" else 0.7)
        first = cap if b2f(cap) < b2f(low) else low            # minsd(cap, low)
    second = i_bits if (i_bits & ~(1 << 63)) < 0x7FF0000000000000 else one
    if variant == "clamp_second":                              # the second value clamped like the fraction
        second = clamp(second, 0)[0]
    return first, second


def model(parsed, n, q, i, variant=None):
    limit = MAX_LEN + 1 if variant == "limit_101" else MAX_LEN
    checks = ((q, "q"), (i, "i"))
    if variant == "i_first":
        checks = checks[::-1]
    out = {}
    for text, name in checks:
        if len(text.encode()) > limit:
            return 0x158, len(text.encode()), None
        kind, value = parsed[text]
        if kind == "err":
            return value, None, None
        out[name] = value
    first, second = clamp(out["q"], out["i"], variant)
    selector = n if variant != "name_order" else (3 - n)
    return OK, None, (selector, first, second)


VARIANTS = ("no_clamp", "cap_one", "clamp_second", "limit_101", "i_first", "name_order")

NUMBERS = (
    "0", "-0", "0.0", "-0.0", "0.5", "0.25", "0.7", "0.69999999999999995559", "0.7000000000000001",
    "0.70000000000000006661", "0.71", "1", "2", "-1", "-0.5", "0.000001", "-0.000001", "5e-324", "1e-400",
    "-1e-400", "1e28", "79228162514264337593543950335", "79228162514264337593543950336",
    "-79228162514264337593543950335", "1e400", "nan", "inf", "-inf", "abc", "", "+0.3", " 0.3", "0.3 ", "1_0",
    "0x1", "1.2.3", "١", "0.3333333333333333333333333333", "0.33333333333333333333333333333",
    "0." + "0" * 97 + "1", "0." + "0" * 98 + "1", "1" * 100, "1" * 101, "0.5" + "0" * 97, "0.5" + "0" * 98)


def cases():
    seen = []
    for k, q in enumerate(NUMBERS):
        seen.append((k % 4, q, "1"))
    for k, i in enumerate(NUMBERS):
        seen.append(((k + 1) % 4, "0.5", i))
    for n in range(4):
        seen.append((n, "0.3", "0.25"))
    long_ = "1" * 101
    for q, i in (("abc", long_), (long_, "abc"), (long_, long_), ("0.3", long_), ("", ""), ("-0", "-0"),
                 ("2", "-2"), ("1e400", "1e400")):
        seen.append((0, q, i))
    out, have = [], set()
    for row in seen:
        if row not in have:
            have.add(row)
            out.append(row)
    return out


def show(text):
    if "\t" in text or "\n" in text:
        raise SystemExit("case text must be TSV-safe")
    return text


def row_text(n, q, i, result):
    status, detail, call = result
    if status == OK:
        sel, first, second = call
        tail = "%x\t-\t%s\t%016x\t%016x" % (status, NAMES[sel], first, second)
    else:
        tail = "%x\t%s\t-\t-\t-" % (status, "-" if detail is None else str(detail))
    return "%s\t%s\t%s\t%s" % (NAMES[n], show(q), show(i), tail)


# ---- static anchors ------------------------------------------------------------------------------------------------

def table_target(image, base, index):
    off = image.offset(base + 4 * index)
    return (base + struct.unpack("<i", image.blob[off:off + 4])[0]) & x.MASK[8]


def static_facts(image):
    relative = image.relative()
    facts = {}
    for name, (handler, table, arm, site, setter, dispatch, _) in LAYOUTS.items():
        rows = {r.va: r for r in x.decode_range(image, arm, site + 5)}  # the arm only
        call = rows[site]
        start, end = image.exact_fde(handler)
        if not start <= arm < site < end or table_target(image, table, WORD - 20) != arm or call.op != "call" or call.target != setter:
            raise SystemExit("static anchor failed for layout %s" % name)
        parses = [va for va, r in rows.items() if arm <= va < site and r.op == "calli" and r.a[0] == "m"
                  and r.a[1:3] == (None, None) and r.a[4] == PARSE_SLOT]
        if len(parses) != 2 or relative[PARSE_SLOT] != WRAP:
            raise SystemExit("parse calls of layout %s" % name)
        facts[name] = {"handler": "%#x" % handler, "table": "%#x" % table, "arm": "%#x" % arm,
                       "setter_call": "%#x" % site, "setter": "%#x" % setter, "dispatcher": "%#x" % dispatch,
                       "parse_calls": ["%#x" % va for va in sorted(parses)]}
    for va, (code, _) in DECODER_STORES.items():
        off = image.offset(va)
        if image.blob[off:off + len(code) // 2].hex() != code or not image.exact_fde(DECODER)[0] <= va < \
                image.exact_fde(DECODER)[1]:
            raise SystemExit("decoder store %#x" % va)
    facts["decoder"] = {"function": "%#x" % DECODER, "stores": {"%#x" % va: what for va, (_, what) in
                                                                 sorted(DECODER_STORES.items())}}
    # 0x2bf2a60 is 0x54cf1b0 with only rel32 targets, rip displacements and table bases changed.
    a = list(x.decode_range(image, *image.exact_fde(0x2BF2A60)))
    b = list(x.decode_range(image, *image.exact_fde(0x54CF1B0)))
    differ = [r.va for r, s in zip(a, b) if (r.op, r.a, r.b, r.width, r.cc) != (s.op, s.a, s.b, s.width, s.cc)]
    for va in differ:
        r = next(r for r in a if r.va == va)
        if not (r.op in ("call", "jmp", "jcc") or r.rip_at is not None or (r.a and r.a[0] == "m" and r.a[1] is None)
                or (r.b and r.b[0] == "m" and r.b[1] is None)):
            raise SystemExit("setter twin differs beyond targets at %#x" % va)
    if len(a) != len(b) or [r.op for r in a] != [s.op for s in b]:
        raise SystemExit("setter twin shape")
    facts["setter_twin"] = {"instructions": len(a), "operand_rows_differing": len(differ)}
    for visitor, variants, _, _ in VISITORS:
        names = []
        for k in range(4):
            slot = variants + 16 * k
            ptr = relative[slot]
            off, loff = image.offset(ptr), image.offset(slot + 8)
            if struct.unpack("<Q", image.blob[loff:loff + 8])[0] != 1:
                raise SystemExit("VARIANTS length")
            names.append(chr(image.blob[off]))
        if "".join(names) != NAMES:
            raise SystemExit("VARIANTS order at %#x" % variants)
    facts["variants_arrays"] = ["%#x" % v for _, v, _, _ in VISITORS]
    return facts


# ---- executed visitors ---------------------------------------------------------------------------------------------

def visitor_rows(image):
    rows = []
    for visitor, variants, ok, unknown in VISITORS:
        m = x.Machine(image)
        relative = image.relative()
        for slot, target in relative.items():
            m.memory.statics[slot] = target
        seen = []

        def lossy(mm):
            mm.memory.put_bytes(mm.regs[x.RDI], words(1 << 63, mm.regs[x.RSI], mm.regs[x.RDX]))

        def unknown_hook(mm):
            seen.append(1)
            mm.regs[x.RAX] = MARK

        m.slots = {relative[LOSSY_SLOT]: lossy}
        m.calls = {unknown: unknown_hook}
        m.real = frozenset()
        inputs = [bytes([c]) for c in range(256)] + [b"", b"dd", b"da", b"vl", b"d\0", b"ad"]
        got = {}
        for data in inputs:
            m.memory.reset(0x10000)
            seen.clear()
            m.memory.put_bytes(T.TEXT, data + b"\0")
            m.memory.put_bytes(OUT, bytes(0x40))
            m.run(visitor, {x.RDI: OUT, x.RSI: T.TEXT, x.RDX: len(data)})
            tag, index = m.memory.read(OUT, 1), m.memory.read(OUT + 1, 1)
            if seen and tag == ok and visitor == 0x2882620:
                raise x.Halt("error with a success tag")
            if not seen and tag != ok:
                raise x.Halt("no error and no success")
            got[data] = None if seen else index
        accepted = {d.decode(): v for d, v in got.items() if v is not None}
        if accepted != {c: k for k, c in enumerate(NAMES)}:
            raise SystemExit("visitor %#x accepts %r" % (visitor, accepted))
        rows.append({"visitor": "%#x" % visitor, "inputs": len(inputs), "accepted": accepted,
                     "refused": sum(v is None for v in got.values())})
    return rows


# ---- executed setters ----------------------------------------------------------------------------------------------

S_SIZE = 0x5000
MAP_ROWS = x.HEAP_BASE + 0x30000


def setter_rows(image):
    relative = image.relative()
    out = []
    for name, (_, _, _, _, setter, dispatch, collector) in LAYOUTS.items():
        for sel in range(4):
            for rows in ((0, 2) if sel == 1 else (0,)):
                m = x.Machine(image)
                m.step_limit = 100000
                mem = m.memory
                mem.reset()
                for slot, target in relative.items():
                    mem.statics[slot] = target
                log, arena = [], [x.HEAP_BASE + 0x40000]

                def alloc(mm):
                    at = arena[0]
                    arena[0] += (mm.regs[x.RDI] + 31) & ~15
                    mm.regs[x.RAX] = at

                calls = {dispatch: lambda mm: log.append((mm.regs[x.RDI] - S, mm.regs[x.RSI] & 0xFF)),
                         relative[ALLOC_SLOT]: alloc, relative[DEALLOC_SLOT]: lambda mm: None}
                m.calls, m.slots = calls, dict(calls)

                class Real:
                    def __contains__(self, target):
                        return target not in calls and 0x1419300 <= target < 0x63F1140
                m.real = Real()
                base = 0x4058 if name != "C" else 0x4BC8
                mem.put_bytes(S, bytes(S_SIZE))
                mem.put_bytes(MAP_ROWS, bytes(0x130 * 2))
                mem.put_bytes(S + base, words(rows, MAP_ROWS if rows else 8, 0, rows))
                mem.write(S + base + 0x40, 1, 1)
                m.xmm[0], m.xmm[1] = f2b(0.25), f2b(-3.0)
                before = mem.bytes_at(S, S_SIZE) + mem.bytes_at(MAP_ROWS, 0x260)
                m.run(setter, {x.RDI: S, x.RSI: sel})
                after = mem.bytes_at(S, S_SIZE) + mem.bytes_at(MAP_ROWS, 0x260)
                diff = []
                for off in range(0, len(after), 8):
                    if before[off:off + 8] != after[off:off + 8]:
                        where = "S+%#x" % off if off < S_SIZE else "row%d+%#x" % divmod(off - S_SIZE, 0x130)
                        diff.append("%s=%s" % (where, after[off:off + 8].hex()))
                out.append({"layout": name, "setter": "%#x" % setter, "selector": sel, "map_rows": rows,
                            "dispatch": ["S+%#x:%d" % c for c in log], "writes": diff,
                            "collector": "%#x" % collector})
    return out


S = x.HEAP_BASE + 0x10000


# ---- mutation ------------------------------------------------------------------------------------------------------

def jcc_sites(image, start, end):
    return [r for r in x.decode_range(image, start, end) if r.op == "jcc"]


def flip(image, row):
    raw = image.blob[image.offset(row.va):image.offset(row.va) + row.size]
    if raw[0] & 0xF0 == 0x70:
        return {row.va: raw[0] ^ 1}
    if raw[0] == 0x0F and raw[1] & 0xF0 == 0x80:
        return {row.va + 1: raw[1] ^ 1}
    raise SystemExit("unknown jcc encoding at %#x" % row.va)


def run_all(rig, entry, rows):
    out = []
    for n, q, i in rows:
        try:
            out.append(rig.handler(entry, n, q, i))
        except (x.Halt, x.Panicked) as stop:
            out.append(("halt", str(stop), None))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    facts = static_facts(image)
    visitors = visitor_rows(image)
    setters = setter_rows(image)
    rig = Rig(image)
    rows = cases()
    texts = sorted({t for _, q, i in rows for t in (q, i)})
    parsed = {t: rig.wrapper(t) for t in texts if len(t.encode()) <= MAX_LEN + 1}
    results = {}
    for name, lay in LAYOUTS.items():
        results[name] = run_all(rig, lay[0], rows)
    mismatches, halts = 0, 0
    for name in LAYOUTS:
        for row, got in zip(rows, results[name]):
            if got[0] == "halt":
                halts += 1
            elif got != model(parsed, *row):
                mismatches += 1
                print("mismatch", name, row, got, model(parsed, *row))
    agree = results["A"] == results["B"] == results["C"]
    controls = {v: sum(model(parsed, *row, variant=v) != model(parsed, *row) for row in rows) for v in VARIANTS}
    oracle = "\t".join(("n", "q", "i", "status", "detail", "selector", "fraction", "second")) + "\n"
    oracle += "".join(row_text(*row, res) + "\n" for row, res in zip(rows, results["B"]))
    # mutation of every conditional jump of the arm, from the arm entry to the setter call, in each handler
    mutants, kills = [], 0
    for name, lay in LAYOUTS.items():
        for site in jcc_sites(image, lay[2], lay[3]):
            mutated = run_all(Rig(image, flip(image, site)), lay[0], rows)
            caught = sum(a != b for a, b in zip(mutated, results[name]))
            kills += caught > 0
            mutants.append("%s\t%#x\t%d" % (name, site.va, caught))
    mutant_text = "layout\tsite\trows_changed\n" + "".join(m + "\n" for m in mutants)
    ok_rows = sum(r[0] == OK for r in results["B"])
    clamped = sum(1 for r in results["B"] if r[0] == OK and r[2][1] == f2b(0.7))
    summary = {
        "target_sha256": x.SHA256, "word": WORD, "static": facts, "visitors": visitors, "setters": setters,
        "handler_rows_per_layout": len(rows), "texts_parsed_alone": len(parsed), "accepted_rows": ok_rows,
        "rows_clamped_to_0.7": clamped,
        "statuses": {"%#x" % s: sum(r[0] == s for r in results["B"]) for s in sorted({r[0] for r in results["B"]
                                                                                         if r[0] != "halt"})},
        "mismatches": mismatches, "halts": halts, "layouts_agree": agree, "negative_controls": controls,
        "mutants": len(mutants), "mutants_killed": kills,
    }
    summary_text = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    print("rows per layout %d, accepted %d, mismatches %d, halts %d, layouts agree %s" % (
        len(rows), ok_rows, mismatches, halts, agree))
    print("negative controls", controls)
    print("mutants killed %d of %d" % (kills, len(mutants)))
    failed = mismatches or halts or not agree or not all(controls.values()) or kills != len(mutants)
    if args.write:
        ORACLE.write_text(oracle)
        SUMMARY.write_text(summary_text)
        MUTANTS.write_text(mutant_text)
    else:
        for path, text in ((ORACLE, oracle), (SUMMARY, summary_text), (MUTANTS, mutant_text)):
            if path.read_text() != text:
                print("differs from committed: %s" % path.name)
                failed = True
    print("FAIL" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
