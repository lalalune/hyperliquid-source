#!/usr/bin/env python3
"""RE-004 #3913: the records node #115 selection 0x54c2af0 emits for a user with an old fee trial.

Reads the pinned ELF only; the binary is never executed.

The whole selection 0x54c2af0 (and its instantiation 0x54c4510) runs from entry to return with
tools/x86_115.py, reusing the harness of ../RE-004-node115-fee-tier-selection-115/selection_emu.py
(its local SSE decoder, the real state reader 0x3c18260 and index lookup 0x3ed25b0). This packet
adds stored fee states (the fee map lookup 0x4716f00 returns 0x100-byte entries written here, so
the reader copies them as target code) and sub-account lists (0x4716880 returns a list of 64-byte
rows, address at +0x18), and passes the day in ecx. Each case is compared, record by record, with
an independent model of the trial branch 0x54c3d45..0x54c3ee8 and of the two change tests
(sub-accounts 0x54c3f9a..0x54c407b, user 0x54c4158..0x54c4238). Ten one-byte mutations of
0x54c2af0 must each change the outputs.

    python3 -B research/work-items/RE-004-i3913-selection-trial-records/verify.py [--write]

--write regenerates cases.tsv (read by src/node115-fees/tests/daily_trial_records_emulation.rs);
without it the file must equal the regenerated text.
"""

import hashlib
import importlib.util
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "selection_emu", HERE.parent / "RE-004-node115-fee-tier-selection-115" / "selection_emu.py")
se = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(se)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H = x.HEAP_BASE
STATE_AT, SUB_LIST, SUB_ROWS = H + 0x9000, H + 0xA000, H + 0xA100
TODAY = se.TODAY
BASE = se.BASE
USER = se.USER
SUBS = (b"\x21" * 20, b"\x22" * 20, b"\x23" * 20)
NAN = math.nan


def require(condition, label):
    if not condition:
        raise ValueError(label)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def state(rates, level=0.0, factor=1.0, date=0, request=(0.0,) * 4, saved=(0.0,) * 4):
    return {"rates": tuple(rates), "level": level, "factor": factor, "date": date & 0xFFFFFFFF,
            "request": tuple(request), "saved": tuple(saved)}


# ---------------------------------------------------------------- independent model

def stake_discount(rows, level):
    """0x54c3c84..0x54c3cdf and its repeat 0x54c3d64..0x54c3dbc."""
    if not rows or rows[0][0] > level:
        return 0.0
    for i in range(1, len(rows)):
        if rows[i][0] > level:
            return rows[i - 1][1]
    return rows[-1][1]


def current(stored, address):
    """0x3c18260 for a non-special address: the stored record or the base default."""
    old = stored.get(address)
    if old is None:
        return state(BASE)
    if not old["date"]:
        return dict(old, request=None, saved=None)
    return old


def model(case):
    stake, user_old, subs, day = case["stake"], case["user"], case["subs"], case["day"]
    stored = dict(subs)
    if user_old is not None:
        stored[USER] = user_old
    level = 0.0
    keep = 1.0 - stake_discount(stake, level)
    selected = tuple(r * keep if 0.0 < r else r for r in BASE)
    old = current(stored, USER)
    new = {"rates": selected, "level": level, "factor": 1.0, "date": 0, "request": None, "saved": None}
    tag, word = 2, 0
    date = old["date"]
    if date:
        adjusted = tuple(q * keep if 0.0 < q else q for q in old["request"])
        diff = [s - a for s, a in zip(selected, adjusted)]
        beneficial = any(d > 0.0 for d in diff)      # maxpd(d, +0) then cmpneqpd +0
        signed = lambda v: v - (1 << 32) if v & 0x80000000 else v  # noqa: E731
        if not beneficial:
            tag, word = 1, day
        elif signed(day) > signed(date):
            tag, word = 0, day
        else:
            rates = tuple(s if math.isnan(a) else (s if s < a else a) for s, a in zip(selected, adjusted))
            new = dict(new, rates=rates, date=date, request=old["request"], saved=selected)

    def core_same(a, b):
        return (a["factor"] == b["factor"] and a["level"] == b["level"]
                and all(p == q for p, q in zip(a["rates"], b["rates"])))

    def trial_same(a, b):
        return (all(p == q for p, q in zip(a["request"], b["request"]))
                and all(p == q for p, q in zip(a["saved"], b["saved"])) and a["date"] == b["date"])

    records = []
    for address, _ in subs:
        o = current(stored, address)
        if not core_same(new, o):
            push = True
        elif new["date"] and o["date"]:
            push = not trial_same(new, o)
        else:
            push = bool(new["date"] | o["date"])
        if push:
            records.append(record(tag, word, new, address))
    if not core_same(new, old):
        push = True
    elif new["date"] and old["date"]:
        push = not trial_same(new, old)
    else:
        push = bool(old["date"])
    if push:
        records.append(record(tag, word, new, USER))
    return records


def record(tag, word, s, address):
    trial = (tuple(map(bits, s["request"])), tuple(map(bits, s["saved"]))) if s["date"] else None
    return {"tag": tag, "word": word, "rates": tuple(map(bits, s["rates"])), "level": bits(s["level"]),
            "factor": bits(s["factor"]), "date": s["date"], "trial": trial, "user": address}


# ---------------------------------------------------------------- cases

Q_LOW = (0.0002, 0.0001, 0.0003, 0.0002)          # every lane below BASE
Q_HIGH = (0.0005, 0.0002, 0.0008, 0.0005)         # every lane at or above BASE
Q_ONE = (0.0005, 0.0002, 0.0008, 0.00039)         # only lane 3 below BASE
Q_EQUAL = BASE                                     # no positive difference
OLD_RATES = (0.0002, 0.0001, 0.0003, 0.0002)
SAVED_OLD = (0.0006, 0.0003, 0.0009, 0.0005)
KEEP = tuple(min(b, q) for b, q in zip(BASE, Q_LOW))
HALF = ((0.0, 0.5),)


def trial(date, request=Q_LOW, saved=SAVED_OLD, rates=OLD_RATES, factor=1.0, level=0.0):
    return state(rates, level, factor, date, request, saved)


def retained(date, request=Q_LOW, saved=BASE, rates=KEEP):
    return trial(date, request, saved, rates)


Q_ZERO = (0.0002, 0.0001, 0.0003, 0.0)
Q_NEG_ZERO = (0.0002, 0.0001, 0.0003, -0.0)
STOP = ((0.0, 0.25), (1.0, 0.5))        # level 0 stops at the second row: discount 0.25
ALL = ((0.0, 0.25), (0.0, 0.5))         # no row above level 0: the last row, 0.5
ABOVE = ((1.0, 0.5),)                    # first threshold above level 0: no discount

CASES = [
    ("no old trial: the selection differs from the stored record", (), trial(0), (), TODAY),
    ("retained before its end date", (), trial(TODAY + 5), (), TODAY),
    ("retained on its end date", (), trial(TODAY), (), TODAY),
    ("expired the day after its end date", (), trial(TODAY - 1), (), TODAY),
    ("no lane beneficial: tag 1", (), trial(TODAY + 5, Q_HIGH), (), TODAY),
    ("no lane beneficial and expired: tag 1 first", (), trial(TODAY - 9, Q_HIGH), (), TODAY),
    ("equal request lanes give no benefit", (), trial(TODAY + 5, Q_EQUAL), (), TODAY),
    ("one beneficial lane keeps the trial", (), trial(TODAY + 5, Q_ONE), (), TODAY),
    ("NaN request lanes give no benefit and keep the selection", (),
     trial(TODAY + 5, (NAN, NAN, 0.0003, NAN)), (), TODAY),
    ("all NaN request lanes: tag 1", (), trial(TODAY + 5, (NAN,) * 4), (), TODAY),
    ("negative request lanes are not discounted", HALF, trial(TODAY + 5, (-0.0001, 0.0003, 0.0008, -0.0002)), (),
     TODAY),
    ("the request is discounted with the selection", HALF, trial(TODAY + 5, (0.0004, 0.0004, 0.0016, 0.001)), (),
     TODAY),
    ("discounted request no longer beneficial", HALF, trial(TODAY + 5, (0.0009, 0.0003, 0.0014, 0.0008)), (), TODAY),
    ("stake scan stops at the first row above the level", STOP, trial(TODAY + 5, (0.0004, 0.0004, 0.0016, 0.001)),
     (), TODAY),
    ("stake scan without a row above the level takes the last", ALL,
     trial(TODAY + 5, (0.0004, 0.0004, 0.0016, 0.001)), (), TODAY),
    ("first stake row above the level: no discount", ABOVE, trial(TODAY + 5, (0.0004, 0.0004, 0.0016, 0.001)), (),
     TODAY),
    ("a negative packed date is before today (signed compare)", (), trial(0x80000005), (), TODAY),
    ("a large positive end date is retained", (), trial(0x7FFFFFFF), (), TODAY),
    ("the day argument decides expiry, not exchange +0x60", (), trial(TODAY + 5), (), TODAY + 6),
    ("a retained state equal to the stored one emits nothing", (), retained(TODAY + 5), (), TODAY),
    ("a retained state with other saved rates is emitted", (), retained(TODAY + 5, saved=SAVED_OLD), (), TODAY),
    ("a NaN saved rate never compares equal", (), retained(TODAY + 5, saved=(NAN,) + BASE[1:]), (), TODAY),
    ("a NaN request lane makes every retained user record differ", (),
     retained(TODAY + 5, request=(0.0002, 0.0001, 0.0003, NAN), rates=(0.0002, 0.0001, 0.0003, 0.0004)), (), TODAY),
    ("sub-accounts under a retained user: request, signed zero and date", (),
     retained(TODAY + 5, request=Q_ZERO, rates=Q_ZERO),
     ((SUBS[0], retained(TODAY + 5, request=(0.0002, 0.0001, 0.00031, 0.0), rates=Q_ZERO)),
      (SUBS[1], retained(TODAY + 5, request=Q_NEG_ZERO, rates=Q_NEG_ZERO)),
      (SUBS[2], retained(TODAY + 6, request=Q_ZERO, rates=Q_ZERO))), TODAY),
    ("sub-accounts: default, equal and own trial under a retained user", (), retained(TODAY + 5, saved=SAVED_OLD),
     ((SUBS[0], None), (SUBS[1], retained(TODAY + 5)), (SUBS[2], trial(TODAY + 1))), TODAY),
    ("sub-accounts under an expired user: a default sub is equal", (), trial(TODAY - 1),
     ((SUBS[0], None), (SUBS[1], trial(TODAY - 1, rates=BASE)), (SUBS[2], trial(0, rates=BASE))), TODAY),
    ("sub-accounts under tag 1", (), trial(TODAY + 5, Q_HIGH),
     ((SUBS[0], trial(TODAY + 5, Q_HIGH, rates=BASE)), (SUBS[1], state(BASE))), TODAY),
    ("user without a record and a sub with a trial", (), None, ((SUBS[0], trial(TODAY + 5)),), TODAY),
    ("stored record without a trial equal to the selection", (), state(BASE), ((SUBS[0], state(BASE)),), TODAY),
    ("tag 1 over stored rates equal to the selection is still emitted", (), trial(TODAY + 5, Q_HIGH, rates=BASE), (),
     TODAY),
    ("expired over stored rates equal to the selection is still emitted", (), trial(TODAY - 1, rates=BASE), (),
     TODAY),
    ("a stored factor alone makes the records differ", (), state(BASE, factor=0.5),
     ((SUBS[0], state(BASE, factor=0.5)), (SUBS[1], state(BASE, level=1.0))), TODAY),
]
CASES = [{"label": c[0], "stake": c[1], "user": c[2], "subs": c[3], "day": c[4]} for c in CASES]


# ---------------------------------------------------------------- interpreter harness

class Run(se.Run):
    def __init__(self, image, case, fn, patches=None):
        super().__init__(image, (case["label"], (), (), (), case["stake"], (0, 0), 0, None, None, None), fn, patches)
        self.case = case
        self.reads = []
        mem = self.m.memory
        self.entries = {}
        stored = list(case["subs"]) + ([(USER, case["user"])] if case["user"] is not None else [])
        for i, (address, s) in enumerate(stored):
            if s is None:
                continue
            at = STATE_AT + 0x100 * i
            body = struct.pack("<Q4dd4d4dIIdd", 1, *s["rates"], s["level"], *s["request"], *s["saved"], s["date"],
                               0, s["factor"], 0.0)
            mem.put_bytes(at, body[:0x80])
            self.entries[address] = at
        mem.write(SUB_LIST, 8, 0)
        mem.write(SUB_LIST + 8, 8, SUB_ROWS)
        mem.write(SUB_LIST + 0x10, 8, len(case["subs"]))
        for i, (address, _) in enumerate(case["subs"]):
            mem.put_bytes(SUB_ROWS + 0x40 * i, b"\x77" * 0x18 + address + b"\x66" * 0x14)
        self.accounts = [USER] + [a for a, _ in case["subs"]]

    def on_fee_lookup(self, m):
        require(m.regs[x.RDI] == se.TRACKER + 0xB0, "fee map is tracker +0xb0")
        key = self.key(m.regs[x.RSI])
        self.reads.append(key)
        m.regs[x.RAX] = self.entries.get(key, 0)

    def on_subs(self, m):
        require(m.regs[x.RDI] == se.EXCHANGE + 0x3C58 and self.key(m.regs[x.RSI]) == USER, "sub-account list key")
        m.regs[x.RAX] = SUB_LIST if self.case["subs"] else 0

    def on_volume(self, m):
        require(m.regs[x.RDI] == se.EXCHANGE - self.shift + 0x3F0 and self.key(m.regs[x.RSI]) in self.accounts,
                "volume row key")
        m.regs[x.RAX] = se.VOLUME_ROWS

    def run(self):
        args = {x.RDI: se.OUT, x.RSI: se.EXCHANGE - self.shift, x.RDX: se.USER_AT, x.RCX: self.case["day"],
                x.R8: 0, x.R9: 0}
        require(self.m.run(self.start, args, (0,)) == se.OUT, "returns the output vector")
        mem = self.m.memory
        cap, ptr, length = (mem.read(se.OUT + 8 * i, 8) for i in range(3))
        records = []
        for i in range(length):
            at = ptr + 0x98 * i
            date = mem.read(at + 0x70, 4)
            trial_words = None
            if date:
                trial_words = (tuple(mem.read(at + 0x30 + 8 * k, 8) for k in range(4)),
                               tuple(mem.read(at + 0x50 + 8 * k, 8) for k in range(4)))
            records.append({"tag": mem.read(at, 1), "word": mem.read(at + 4, 4),
                            "rates": tuple(mem.read(at + 8 + 8 * k, 8) for k in range(4)),
                            "level": mem.read(at + 0x28, 8), "factor": mem.read(at + 0x78, 8), "date": date,
                            "trial": trial_words, "user": mem.bytes_at(at + 0x80, 20)})
        # The reader runs once for the user (0x54c2c2b) and once per sub-account (0x54c3f94).
        require(self.reads == [USER] + [a for a, _ in self.case["subs"]], "state reads %r" % self.reads)
        return {"records": records, "reports": self.reports}


def decode_range(image, start, end):
    old = x.decode
    x.decode = se.decode_local
    try:
        return x.decode_range(image, start, end)
    finally:
        x.decode = old


def run_cases(image, fn, patches=None):
    results = []
    old = x.decode
    x.decode = se.decode_local
    try:
        for case in CASES:
            run = Run(image, case, fn, patches)
            try:
                result = run.run()
            except (x.Halt, ValueError, x.EvidenceError) as error:
                result = ("stopped", str(error))
            results.append((result, frozenset(run.m.seen)))
    finally:
        x.decode = old
    return results


UNREACHED = [0x54C4234]

# (address, original byte, replacement, label)
CONTROLS = [
    (0x54C3E55, 0x74, 0x75, "benefit test inverted (je -> jne)"),
    (0x54C3E64, 0x7E, 0x7C, "end date exclusive (jle -> jl)"),
    (0x54C3E64, 0x7E, 0x76, "unsigned date compare (jle -> jbe)"),
    (0x54C3E6A, 0x00, 0x01, "expired tag stored as 1"),
    (0x54C3EE1, 0x00, 0x05, "retained word stored as 5"),
    (0x54C3E3B, 0xE3, 0xE4, "lanes 2/3 benefit maxpd xmm4, xmm4 (negative differences count)"),
    (0x54C4009, 0x74, 0x75, "sub-account new-date test inverted"),
    (0x54C4071, 0x84, 0x85, "sub-account date equality inverted"),
    (0x54C4239, 0x84, 0x85, "user skip when the old date is 0 inverted"),
    (0x54C422F, 0x84, 0x85, "user date equality inverted"),
]


def encode_state(s):
    if s is None:
        return "-"
    words = [*map(bits, s["rates"]), bits(s["level"]), bits(s["factor"]), s["date"], *map(bits, s["request"]),
             *map(bits, s["saved"])]
    return ",".join("%x" % w for w in words)


def encode_record(r):
    trial = ",".join("%x" % w for w in (r["trial"][0] + r["trial"][1])) if r["trial"] else "-"
    return "%d/%x/%s/%s/%x/%x/%x/%s" % (r["tag"], r["word"], r["user"].hex(), ",".join("%x" % w for w in r["rates"]),
                                       r["level"], r["factor"], r["date"], trial)


def tsv(results):
    lines = ["# label\tday\tstake rows (threshold:discount bits)\tuser state\tsub-accounts (address=state)\trecords "
             "(tag/word/address/rates/level/factor/date/request+saved)"]
    for case, result in zip(CASES, results):
        stake = ";".join("%x:%x" % (bits(a), bits(b)) for a, b in case["stake"]) or "-"
        subs = ";".join("%s=%s" % (a.hex(), encode_state(s)) for a, s in case["subs"]) or "-"
        records = ";".join(map(encode_record, result["records"])) or "-"
        lines.append("\t".join((case["label"], "%x" % case["day"], stake, encode_state(case["user"]), subs, records)))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    summary, seen = {}, {}
    for fn, (start, end, _, _) in se.FUNCTIONS.items():
        require(image.exact_fde(start) == (start, end), "selection FDE %s" % fn)
        results = run_cases(image, fn)
        for case, (result, _) in zip(CASES, results):
            require(isinstance(result, dict), "%s %s: %s" % (fn, case["label"], result))
            want = model(case)
            require(result["records"] == want, "%s %s: records\n%r\nmodel\n%r" % (fn, case["label"],
                                                                                result["records"], want))
            require(result["reports"] == 0, "no overflow report")
        summary[fn] = [r for r, _ in results]
        seen[fn] = set().union(*(s for _, s in results))
    require(summary["0x54c2af0"] == summary["0x54c4510"], "instantiation gives the same records")
    branch = decode_range(image, 0x54C3D45, 0x54C3EE8)
    trial_seen = sum(row.va in seen["0x54c2af0"] for row in branch)
    require(trial_seen == len(branch), "every trial-branch instruction is interpreted (%d/%d)" % (trial_seen,
                                                                                               len(branch)))
    # 0x54c4234 is the user's date-mismatch exit: the user's new date is either 0 or its own old
    # date (0x54c3d45, 0x54c3ee5), so with both dates nonzero they are always equal there.
    tests = decode_range(image, 0x54C3F9A, 0x54C4090) + decode_range(image, 0x54C4158, 0x54C423E)
    tests_seen = sum(row.va in seen["0x54c2af0"] for row in tests)
    unreached = sorted(row.va for row in tests if row.va not in seen["0x54c2af0"])
    require(unreached == UNREACHED, "change-test instructions not interpreted: %s" % [hex(v) for v in unreached])
    base = summary["0x54c2af0"]
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(image.blob[image.offset(address)] == original, "control byte %#x" % address)
        mutated = [r for r, _ in run_cases(image, "0x54c2af0", {address: replacement})]
        require(mutated != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(base)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the regenerated text")
    tags = {}
    for result in base:
        for r in result["records"]:
            tags[r["tag"]] = tags.get(r["tag"], 0) + 1
    return {"functions": list(se.FUNCTIONS), "cases": len(CASES),
            "records": sum(len(r["records"]) for r in base), "records_by_tag": dict(sorted(tags.items())),
            "trial_branch_instructions": "%d of %d" % (trial_seen, len(branch)),
            "change_test_instructions": "%d of %d" % (tests_seen, len(tests)),
            "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
            "outputs_sha256": hashlib.sha256(repr(base).encode()).hexdigest(),
            "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest()}


if __name__ == "__main__":
    print(check("--write" in sys.argv[1:]))
