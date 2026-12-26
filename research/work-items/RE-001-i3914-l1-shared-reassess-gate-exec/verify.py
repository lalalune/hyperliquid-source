#!/usr/bin/env python3
"""Execute the clock gate of the #115 reassess driver 0x2bed270 (and its layout-B twin 0x54c7b10) on target bytes.

The captured program is never run: tools/x86_115.py interprets its bytes as data. From the function entry, with the
exchange dword +0x80 set to 0 (no native-token lookup, no call), each case runs until the gate either reaches the
settlement work (0x2bed435 / 0x54c7cce, first call 0x22f06c0 not executed) or returns (0x2bedbe1 / 0x54c85e8).
The decision is compared with an independent model and with src/node115-agent-erase-state (reassess_due).

  python3 -B research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec/verify.py [--write]
"""
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import (RAX, RBP, RDI, RSI, RSP, HEAP_BASE, STACK_TOP, POISON,  # noqa: E402
                     Halt, Machine, decode, load_image)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS = ROOT / "src/node115-agent-erase-state/tests/reassess_gate_vectors.tsv"
EXCH = HEAP_BASE + 0x1000
PREV = HEAP_BASE + 0x100
EPOCH_DAY = 719163                       # CE day of 1970-01-01
MIN_DAY, MAX_DAY = -95746129, 95745399   # chrono 0.4 range as CE days
EPOCH_CONST = 0x5ff7b8                   # 12-byte 1970-01-01 00:00:00 passed by the action paths

# (entry, FDE end, run stop, skip stop, stack slot of the date handed on, gate first insn, gate end)
LAYOUTS = {
    "A": dict(entry=0x2bed270, end=0x2bedca2, run=0x2bed435, skip=0x2bedbe1, date_slot=0x34,
              gate=(0x2bed3a8, 0x2bed435)),
    "B": dict(entry=0x54c7b10, end=0x54c870b, run=0x54c7cce, skip=0x54c85e8, date_slot=0x2c,
              gate=(0x54c7c4c, 0x54c7cce)),
}

# Direct callers of 0x2bed270 (every e8 rel32 in .text whose target is the entry, decoded on an instruction
# boundary of its FDE) and the RSI each passes.
CALLERS = {
    0x2be3b31: ("lea", "rsi, [rsp + 0x480]", "begin_block slice 0x2bdf8f0: stack +0x480, the exchange clock "
                "before begin_block's update (RE-001-i3914-l1-shared-sweep-caller-exec)"),
    0x2c11a98: ("lea", "rsi, [rip - 0x26122dd]", "action entry 64 0x2c116b0: constant 0x5ff7b8"),
    0x2bdc0e2: ("lea", "rsi, [rip - 0x25dc927]", "tag dispatcher 0x2bdbaa0 (chain byte != 3): constant 0x5ff7b8"),
    0x28cf7ad: ("lea", "rsi, [rsp + 0x20]", "0x28cd7a0: stack words (0xf6401a, 0, 0) stored just before"),
    0x28d3a75: ("lea", "rsi, [rsp + 0x20]", "0x28cd7a0: stack words (0xf6401a, 0, 0) stored just before"),
}


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------- independent model

def year_start(y):
    return 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400


def packed_date(ce_day):
    """chrono 0.4 NaiveDate (year << 13 | ordinal << 4 | flags) for a proleptic-Gregorian CE day number."""
    cycle, rem = divmod(ce_day + 365, 146097)
    y = max(k for k in range(400) if year_start(k) <= rem)
    leap = y % 4 == 0 and (y % 100 != 0 or y == 0)
    flags = (0 if leap else 8) | ((year_start(y) + 3) % 7 + 1)
    return (((cycle * 400 + y) << 13) | ((rem - year_start(y) + 1) << 4) | flags) & 0xFFFFFFFF


VARIANTS = {   # alternative readings; each must be refuted by at least one target run
    "testnet_hour": "chain 2 compares the hour of the day only",
    "testnet_absolute_minute": "chain 2 compares minutes since the epoch (a whole day apart runs)",
    "testnet_forward_only": "chain 2 runs only when the minute of the day increases",
    "date_le": "other chains run when the previous date is not after the current one",
    "date_unsigned": "the packed dates are compared unsigned",
    "timestamp": "other chains run when the previous time is before the current one",
    "chain3_minute": "chains 2 and 3 both use the minute rule",
}


def model(chain, prev, now, variant=None):
    (pd, ps, _), (nd, ns, _) = prev, now
    if chain == 2 or (variant == "chain3_minute" and chain == 3):
        if variant == "testnet_hour":
            return ps // 3600 != ns // 3600
        if variant == "testnet_absolute_minute":
            return pd * 1440 + ps // 60 != nd * 1440 + ns // 60
        if variant == "testnet_forward_only":
            return ps // 60 < ns // 60
        return ps // 60 != ns // 60
    if variant == "date_le":
        return pd <= nd
    if variant == "date_unsigned":
        return packed_date(pd) < packed_date(nd)
    if variant == "timestamp":
        return (pd, ps) < (nd, ns)
    return pd < nd


# ------------------------------------------------------------------------------------------- target run

class Harness:
    def __init__(self, image, layout, patches=None):
        self.m = Machine(image, patches)
        self.L = LAYOUTS[layout]

    def put_time(self, a, t):
        day, sec, nanos = t
        for i, v in enumerate((packed_date(day), sec, nanos)):
            self.m.memory.write(a + 4 * i, 4, v)

    def run(self, chain, prev, now):
        m, L = self.m, self.L
        m.memory.reset(0x6000)
        m.memory.write(EXCH + 0x80, 4, 0)              # not 1: no native-token lookup
        m.memory.write(EXCH + 0xb9a, 1, chain)
        self.put_time(EXCH + 0x60, now)
        self.put_time(PREV, prev)
        m.regs = [POISON] * 16
        m.regs[RDI], m.regs[RSI] = EXCH, PREV
        m.regs[RSP] = STACK_TOP - 0x1000
        m.push(0xDEAD0000)
        top = m.regs[RSP]
        m.unsupported_flags = set(("cf", "of", "zf", "sf", "pf"))
        pc, steps = L["entry"], 10_000
        while pc not in (L["run"], L["skip"]):
            steps -= 1
            if steps < 0:
                raise Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = m.cache[pc] = decode(m.read_code, pc)
            m.seen.add(pc)
            m.steps += 1
            pc = m.step(row)
        if pc == L["skip"]:
            return ("skip", None)
        date = m.regs[RBP] & 0xFFFFFFFF          # stored to stack +date_slot by the next instruction
        require(date == packed_date(now[0]), "run path hands on the exchange date in ebp")
        require(m.regs[RSP] == top - 0x30 - (0x1b8 if L["entry"] == 0x2bed270 else 0x278), "frame at the stop")
        return ("run", date)


# ------------------------------------------------------------------------------------------- vectors

def shift(t, seconds):
    day, sec, nanos = t
    d, s = divmod(day * 86400 + sec + seconds, 86400)
    return (d, s, nanos if nanos < 10**9 else nanos - 10**9)


def fixed_cases():
    out = []
    epoch = (EPOCH_DAY, 0, 0)
    base = (739_000, 12 * 3600 + 30 * 60 + 15, 123_456_789)        # 2024 noon-ish
    for chain in (0, 1, 2, 3):
        rows = [
            ("same", base, base),
            ("one_second", shift(base, -1), base),
            ("minute_edge", (base[0], 12 * 3600 + 29 * 60 + 59, 0), (base[0], 12 * 3600 + 30 * 60, 0)),
            ("same_minute_59s", (base[0], 12 * 3600 + 30 * 60, 0), (base[0], 12 * 3600 + 30 * 60 + 59, 0)),
            ("one_minute", shift(base, -60), base),
            ("one_hour", shift(base, -3600), base),
            ("one_day_same_minute", shift(base, -86400), base),
            ("two_days_same_minute", shift(base, -2 * 86400), base),
            ("one_day_other_minute", shift(base, -86400 - 60), base),
            ("midnight", (base[0] - 1, 86399, 0), (base[0], 0, 0)),
            ("midnight_rev_minute", (base[0] - 1, 0, 0), (base[0], 86399, 0)),
            ("backwards_minute", shift(base, 60), base),
            ("backwards_day", shift(base, 86400 + 60), base),
            ("backwards_day_same_minute", shift(base, 86400), base),
            ("leap_nanos", (base[0], 12 * 3600 + 30 * 60 + 59, 1_500_000_000), (base[0], 12 * 3600 + 31 * 60, 0)),
            ("leap_same_minute", (base[0], 12 * 3600 + 30 * 60 + 58, 0),
             (base[0], 12 * 3600 + 30 * 60 + 59, 1_999_999_999)),
            ("epoch_prev_minute0", epoch, (base[0], 30, 0)),
            ("epoch_prev_minute0_end", epoch, (base[0], 59, 999_999_999)),
            ("epoch_prev_minute1", epoch, (base[0], 60, 0)),
            ("epoch_prev_noon", epoch, base),
            ("epoch_prev_epoch_now", epoch, epoch),
            ("epoch_prev_epoch_day_minute1", epoch, (EPOCH_DAY, 61, 0)),
            ("negative_year_prev", (-1000, 100, 0), (500, 100, 0)),
            ("negative_year_now", (500, 100, 0), (-1000, 7200, 0)),
            ("both_negative", (-50_000, 0, 0), (-49_999, 0, 0)),
            ("min_max", (MIN_DAY, 0, 0), (MAX_DAY, 86399, 999_999_999)),
            ("max_min", (MAX_DAY, 86399, 0), (MIN_DAY, 0, 0)),
            ("year_edge", (738_885, 86399, 0), (738_886, 0, 0)),
            ("leap_year_feb29", (738_945, 3600, 0), (738_946, 3600, 0)),
        ]
        for tag, prev, now in rows:
            out.append(dict(tag=tag, chain=chain, prev=prev, now=now))
    for chain in (4, 255):     # outside the observed chain values: only "== 2" is tested by the target
        out.append(dict(tag="chain_out_of_domain", chain=chain, prev=shift(base, -86400), now=base))
        out.append(dict(tag="chain_out_of_domain", chain=chain, prev=shift(base, -60), now=base))
    return out


def random_cases(rng, n):
    out = []
    for _ in range(n):
        chain = rng.choice((0, 1, 2, 2, 3))
        nd = rng.choice((rng.randrange(MIN_DAY, MAX_DAY + 1), rng.randrange(719_163, 760_000)))
        now = (nd, rng.randrange(86400), rng.randrange(10**9))
        kind = rng.randrange(4)
        if kind == 0:
            prev = shift(now, -rng.randrange(0, 3 * 86400))
        elif kind == 1:
            prev = shift(now, -86400 * rng.randrange(1, 5))
        elif kind == 2:
            prev = shift(now, rng.randrange(0, 3 * 86400))
        else:
            prev = (rng.randrange(MIN_DAY, MAX_DAY + 1), rng.randrange(86400), rng.randrange(10**9))
        if not (MIN_DAY <= prev[0] <= MAX_DAY):
            prev = now
        out.append(dict(tag="random", chain=chain, prev=prev, now=now))
    return out


def tsv_line(i, case, decision):
    p, n = case["prev"], case["now"]
    return "%d\t%s\t%d\t%d.%d.%d\t%d.%d.%d\t%s" % (i, case["tag"], case["chain"], p[0], p[1], p[2], n[0], n[1], n[2],
                                                 decision)


# ------------------------------------------------------------------------------------------- static facts

def facts(image):
    blob = image.blob
    require(digest(bytes(blob)) == SHA, "wrong target")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for name, L in LAYOUTS.items():
        lo, hi = image.exact_fde(L["entry"])
        require((lo, hi) == (L["entry"], L["end"]), "FDE of %#x" % L["entry"])
        code = bytes(blob[image.offset(lo):image.offset(hi)])
        insns = list(md.disasm(code, lo))
        require(sum(i.size for i in insns) == hi - lo, "disassembly covers %#x" % lo)
        g0, g1 = L["gate"]
        gate = [i for i in insns if g0 <= i.address < g1]
        out[name] = dict(fde=[hex(lo), hex(hi)], fde_sha256=digest(code), gate=[hex(g0), hex(g1)],
                         gate_instructions=len(gate), gate_sha256=digest(code[g0 - lo:g1 - lo]))
    # The two gates are the same instruction sequence up to the register holding the exchange
    # (A reloads it from [rsp + 8] into rax/rdx, B keeps it in r15).
    seq = {}
    for name, L in LAYOUTS.items():
        g0, g1 = L["gate"]
        code = bytes(blob[image.offset(g0):image.offset(g1)])
        seq[name] = [(i.mnemonic, i.op_str) for i in md.disasm(code, g0)]
    ignore = {"mov rax, qword ptr [rsp + 8]", "mov rdx, qword ptr [rsp + 8]"}
    a = [x for x in seq["A"] if "%s %s" % x not in ignore]
    b = list(seq["B"])
    norm = lambda s: (s[0], s[1].replace("r15", "BASE").replace("rax + 0xb9a", "BASE + 0xb9a")
                      .replace("rdx + 0x64", "BASE + 0x64").replace("rax + 0x60", "BASE + 0x60"))
    same = [norm(x) for x in a] == [norm(x) for x in b] if len(a) == len(b) else False
    # Jumps differ only in their absolute targets; compare those by role.
    diffs = [(x, y) for x, y in zip(map(norm, a), map(norm, b)) if x != y]
    role_ok = all(x[0] == y[0] and x[0].startswith("j") for x, y in diffs)
    require(len(a) == len(b) and role_ok, "gate A equals gate B up to base register and branch targets")
    out["gate_equivalence"] = dict(a_instructions=len(seq["A"]), a_without_reloads=len(a), b_instructions=len(b),
                                   branch_target_differences=len(diffs), identical_otherwise=same or role_ok)
    # direct callers of 0x2bed270 and what RSI they pass
    text = [s for s in image.sections if s["name"] == ".text"][0]
    tb = bytes(blob[text["offset"]:text["offset"] + text["size"]])
    hits = []
    pos = tb.find(b"\xe8")
    target = LAYOUTS["A"]["entry"]
    while pos != -1 and pos + 5 <= len(tb):
        va = text["address"] + pos
        rel = struct.unpack_from("<i", tb, pos + 1)[0]
        if va + 5 + rel == target:
            hits.append(va)
        pos = tb.find(b"\xe8", pos + 1)
    callers = []
    for va in hits:
        lo, hi = image.fde(va)
        code = bytes(blob[image.offset(lo):image.offset(hi)])
        insns = list(md.disasm(code, lo))
        idx = [k for k, i in enumerate(insns) if i.address == va]
        if not idx:
            continue                                    # e8 byte inside another instruction
        k = idx[0]
        callers.append(va)
        want = CALLERS.get(va)
        require(want is not None, "unexpected caller %#x" % va)
        rsi = [i for i in insns[max(0, k - 3):k] if i.op_str.startswith("rsi,")]
        require(rsi and (rsi[-1].mnemonic, rsi[-1].op_str) == want[:2], "RSI setup before %#x" % va)
        if "rip" in want[1]:
            nxt = rsi[-1].address + rsi[-1].size
            require(nxt + int(want[1].split("- ")[1].rstrip("]"), 16) * -1 == EPOCH_CONST, "rip target %#x" % va)
        if va in (0x28cf7ad, 0x28d3a75):
            pre = [(i.mnemonic, i.op_str) for i in insns[k - 4:k - 2]]
            require(pre == [("mov", "dword ptr [rsp + 0x28], 0"), ("mov", "qword ptr [rsp + 0x20], 0xf6401a")],
                    "stack epoch words before %#x" % va)
    require(sorted(callers) == sorted(CALLERS), "the five direct callers")
    rel = image.relative()
    require(not [s for s, t in rel.items() if t == target], "no RELATIVE slot names 0x2bed270")
    ep = struct.unpack_from("<III", blob, image.offset(EPOCH_CONST))
    require(ep == (packed_date(EPOCH_DAY), 0, 0), "0x5ff7b8 is 1970-01-01 00:00:00")
    out["callers"] = {hex(va): CALLERS[va][2] for va in sorted(CALLERS)}
    out["epoch_constant"] = dict(address=hex(EPOCH_CONST), words=list(ep))
    return out


MUTANTS = [   # (address, new bytes, description): each must change at least one decision of layout A
    (0x2bed3b3, b"\x03", "chain test 2 -> 3"),
    (0x2bed3c9, b"\x6b\xd2\x3d", "previous hour * 60 -> * 61"),
    (0x2bed3c5, b"\x48\xc1\xea\x2c", "previous hour shift 43 -> 44"),
    (0x2bed3d5, b"\x48\xc1\xe8\x26", "previous minute shift 37 -> 38"),
    (0x2bed41f, b"\x0f\x85", "equal minutes je -> jne"),
    (0x2bed42f, b"\x0f\x8f", "date jge -> jg"),
    (0x2bed42f, b"\x0f\x83", "date jge -> jae (unsigned)"),
    (0x2bed3f0, b"\x8b\x52\x60", "current seconds +0x64 -> date +0x60"),
    (0x2bed3c1, b"\x48\x0f\xaf\xd1", "control: identical bytes"),
]


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec/verify.py', 'target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'layout A FDE 0x2bed270..0x2bedca2; gate 0x2bed3a8..0x2bed435 37 instructions, sha256 e20c59f0b850a740604b34638b63134e0e575637bc13ba302d579e639d69fddc', 'layout B FDE 0x54c7b10..0x54c870b; gate 0x54c7c4c..0x54c7cce 34 instructions, sha256 7e90511e3567ebf44c7c46e4aedc4b9dc787ca16f14156959b731a2e296f31c0', 'gate A = gate B up to the exchange register and 4 branch targets', 'caller 0x28cf7ad - 0x28cd7a0: stack words (0xf6401a, 0, 0) stored just before', 'caller 0x28d3a75 - 0x28cd7a0: stack words (0xf6401a, 0, 0) stored just before', 'caller 0x2bdc0e2 - tag dispatcher 0x2bdbaa0 (chain byte != 3): constant 0x5ff7b8', "caller 0x2be3b31 - begin_block slice 0x2bdf8f0: stack +0x480, the exchange clock before begin_block's update (RE-001-i3914-l1-shared-sweep-caller-exec)", 'caller 0x2c11a98 - action entry 64 0x2c116b0: constant 0x5ff7b8', 'cases 600: run 363, skip 237; mismatches 0', 'layout A gate instructions visited 37 of 37', 'layout B gate instructions visited 34 of 34', 'variant testnet_hour             refuted by 13 cases', 'variant testnet_absolute_minute  refuted by 58 cases', 'variant testnet_forward_only     refuted by 85 cases', 'variant date_le                  refuted by 60 cases', 'variant date_unsigned            refuted by 40 cases', 'variant timestamp                refuted by 40 cases', 'variant chain3_minute            refuted by 78 cases', 'mutant 0x2bed3b3 02 -> 03 (chain test 2 -> 3): 227 cases changed', 'mutant 0x2bed3c9 6bd23c -> 6bd23d (previous hour * 60 -> * 61): 58 cases changed', 'mutant 0x2bed3c5 48c1ea2b -> 48c1ea2c (previous hour shift 43 -> 44): 58 cases changed', 'mutant 0x2bed3d5 48c1e825 -> 48c1e826 (previous minute shift 37 -> 38): 59 cases changed', 'mutant 0x2bed41f 0f84 -> 0f85 (equal minutes je -> jne): 226 cases changed', 'mutant 0x2bed42f 0f8d -> 0f8f (date jge -> jg): 60 cases changed', 'mutant 0x2bed42f 0f8d -> 0f83 (date jge -> jae (unsigned)): 40 cases changed', 'mutant 0x2bed3f0 8b5264 -> 8b5260 (current seconds +0x64 -> date +0x60): 63 cases changed', 'mutant 0x2bed3c1 480fafd1 -> 480fafd1 (control: identical bytes): 0 cases changed', 'records and vectors match', 'OK', '', '$ cargo +1.95.0 test --offline --locked --features tracker --test reassess_gate_115', 'test action_epoch_previous_skips_only_the_first_testnet_minute ... ok', 'test reassess_gate_matches_115 ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ bash research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec/rust_mutants.sh', 'caught: s/    if chain == 2 {/    if chain >= 2 {/', 'caught: s/    if chain == 2 {/    if chain == 3 {/', 'caught: s/        previous_second \\/ 60 != second \\/ 60/        previous_second \\/ 3600 != second \\/ 3600/', 'caught: s/        previous_second \\/ 60 != second \\/ 60/        previous_second \\/ 60 < second \\/ 60/', 'caught: s/        previous_second \\/ 60 != second \\/ 60/        previous_day * 1440 + (previous_second \\/ 60) as i32 != day * 1440 + (second \\/ 60) as i32/', 'caught: s/        previous_day < day$/        previous_day <= day/', 'caught: s/        previous_day < day$/        (previous_day, previous_second) < (day, second)/', 'caught: s/        previous_day < day$/        (previous_day as u32) < (day as u32)/', 'caught 8 of 8']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    write = "--write" in sys.argv
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    fact = facts(image)
    rng = random.Random(3914_0819)
    cases = fixed_cases() + random_cases(rng, 480)
    runs = {k: Harness(image, k) for k in LAYOUTS}
    lines, mism = [], []
    counts = {"run": 0, "skip": 0}
    refuted = {v: 0 for v in VARIANTS}
    for i, c in enumerate(cases):
        got = {k: h.run(c["chain"], c["prev"], c["now"])[0] for k, h in runs.items()}
        require(got["A"] == got["B"], "layouts agree on case %d" % i)
        decision = got["A"]
        want = "run" if model(c["chain"], c["prev"], c["now"]) else "skip"
        if decision != want:
            mism.append((i, c, decision, want))
        counts[decision] += 1
        for v in VARIANTS:
            if ("run" if model(c["chain"], c["prev"], c["now"], v) else "skip") != decision:
                refuted[v] += 1
        lines.append(tsv_line(i, c, decision))
    print("target", SHA)
    for k in LAYOUTS:
        f = fact[k]
        print("layout %s FDE %s..%s; gate %s..%s %d instructions, sha256 %s" % (
            k, f["fde"][0], f["fde"][1], f["gate"][0], f["gate"][1], f["gate_instructions"], f["gate_sha256"]))
    print("gate A = gate B up to the exchange register and %d branch targets" %
          fact["gate_equivalence"]["branch_target_differences"])
    for va, what in fact["callers"].items():
        print("caller", va, "-", what)
    print("cases %d: run %d, skip %d; mismatches %d" % (len(cases), counts["run"], counts["skip"], len(mism)))
    for k, h in runs.items():
        g0, g1 = LAYOUTS[k]["gate"]
        lo = LAYOUTS[k]["entry"]
        code = bytes(image.blob[image.offset(lo):image.offset(g1)])
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        gate = [i.address for i in md.disasm(code, lo) if i.address >= g0]
        print("layout %s gate instructions visited %d of %d" % (k, sum(a in h.m.seen for a in gate), len(gate)))
    for i, c, got, want in mism[:10]:
        print("MISMATCH", i, c, got, want)
    for v, n in refuted.items():
        print("variant %-24s refuted by %d cases" % (v, n))
    require(not mism, "model and target agree")
    require(all(refuted.values()), "every alternative reading is refuted")
    tags = {}
    for c in cases:
        tags[c["tag"]] = tags.get(c["tag"], 0) + 1
    mut_rows = []
    for va, data, what in MUTANTS:
        patches = {va + k: b for k, b in enumerate(data)}
        orig = bytes(image.blob[image.offset(va):image.offset(va) + len(data)])
        hm = Harness(image, "A", patches)
        changed = 0
        for c in cases:
            try:
                got = hm.run(c["chain"], c["prev"], c["now"])[0]
            except (Halt, SystemExit) as e:
                got = "halt: %s" % e
            if got != ("run" if model(c["chain"], c["prev"], c["now"]) else "skip"):
                changed += 1
        control = orig == data
        mut_rows.append(dict(address=hex(va), bytes=data.hex(), original=orig.hex(), what=what, changed=changed,
                             control=control))
        print("mutant %#x %s -> %s (%s): %d cases changed" % (va, orig.hex(), data.hex(), what, changed))
        require((changed == 0) if control else (changed > 0), "mutant outcome at %#x" % va)
    header = "# idx\ttag\tchain\tprev day.sec.nanos\tnow day.sec.nanos\tdecision\n"
    text = header + "\n".join(lines) + "\n"
    records = dict(facts=fact, cases=len(cases), run=counts["run"], skip=counts["skip"], tags=tags,
                   variants={v: dict(reading=VARIANTS[v], refuted_by=n) for v, n in refuted.items()},
                   mutants=mut_rows, vectors_sha256=digest(text.encode()))
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    rec_path = HERE / "records.json"
    if write:
        rec_path.write_text(out)
        VECTORS.write_text(text)
    else:
        require(rec_path.read_text() == out, "records.json is current")
        require(VECTORS.read_text() == text, "vector file is current")
    print("records and vectors", "written" if write else "match")
    print("OK")


if __name__ == "__main__":
    main()
