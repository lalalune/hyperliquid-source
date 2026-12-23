#!/usr/bin/env python3
"""RE-011 #3917: the global votes that set the Bridge2 members dvpd and oaw and the withdrawal switch of #115.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each vote runs through
the three vote_global.rs handlers 0x28cd7a0, 0x538cd30 and 0x5397b50 from entry to return, on an exchange state whose
bytes are compared before and after:

    word 118 (ccc)      one text: the seconds a deposit stays in dvp
    word 95 (BB), "L"   a bool
    word 95 (BB), "o"   a bool

    python3 -B research/work-items/RE-011-i3917-bridge-switch-votes/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x  # noqa: E402

spec = importlib.util.spec_from_file_location("hard_policy_vote", HERE.parent / "RE-009-i3923-hard-policy-vote-115/verify.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
words, OK = H.words, H.OK

# handler, jump table, arm of word 118, arm of word 95, its inner table, start of Bridge2, switch
LAYOUTS = {
    "A": (0x28CD7A0, 0x5FC024, 0x28CF1D2, 0x28CE502, 0x5FC254, 0xBA0, 0x37DA),
    "B": (0x538CD30, 0x92246C, 0x538E76A, 0x538DA8B, None, 0xBA0, 0x37DA),
    "C": (0x5397B50, 0x9226B4, 0x539958A, 0x53988AB, None, 0x1710, None),
}
DVPD, OAW = 0x1C0, 0x1E4                     # in Bridge2: the names the serializer 0x44d2370 writes
CHECK, CHECK_B, PARSE, REPORT = 0x25D5950, 0x50BB630, 0x421E630, 0x4524E40
S, S_SIZE = x.HEAP_BASE + 0x10000, 0x6000
INNER = {"L": 0x8000000000000002, "o": 0x8000000000000006}  # the first word of the inner enum
OLD = H.f2b(7.5)

TEXTS = (*H.NUMBERS, "60", "300", "86400.25", "0.000000001", "9223372036.854775807", "5e-1", "0." + "0" * 27 + "1",
         "2.2250738585072014e-308", "-0.0000000000000000000000000001", "-79228162514264337593543950336",
         "-1" + "0" * 98, "-1" + "0" * 99)
CASES = [("ccc", text, 0, 0) for text in dict.fromkeys(TEXTS)] + [
    (kind, value, switch, oaw) for kind in "Lo" for value in (0, 1) for switch in (0, 1) for oaw in (0, 1)]


class Rig(H.Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls[REPORT] = self.slots[REPORT] = self.report
        self.real = self.real | H.T.closure(image, (CHECK, CHECK_B, PARSE), {*self.slots, *self.calls, H.T.UNWIND})

    def report(self, m):
        self.reports.append(m.regs[x.RDI] & 0xFFFFFFFF)

    def vote(self, name, case):
        """(status, dvpd bits, switch, oaw, reports); any other change of the state stops the run."""
        handler, _, _, _, _, bridge, switch_at = LAYOUTS[name]
        kind, value, switch, oaw = case
        self.begin()
        mem = self.memory
        mem.reset()
        self.reports = []
        state = bytearray(b"\x5a" * S_SIZE)
        switch_at = switch_at or SWITCH_C
        state[switch_at], state[bridge + OAW] = switch, oaw
        state[bridge + DVPD:bridge + DVPD + 8] = words(OLD)
        mem.put_bytes(S, bytes(state))
        kept = set(self.live)
        mem.put_bytes(H.VOTE, words(118) + self.string(value) if kind == "ccc"
                      else words(95, INNER[kind]) + bytes([value]) + b"\x5a" * 15)
        mem.put_bytes(H.OUT, bytes(0x70))
        self.run(handler, {x.RDI: H.OUT, x.RSI: H.VOTE, x.RDX: S})
        self.finish(kept)
        after = bytearray(mem.bytes_at(S, S_SIZE))
        got = (mem.read(H.OUT, 2), struct.unpack_from("<Q", after, bridge + DVPD)[0], after[switch_at],
               after[bridge + OAW], len(self.reports))
        for at, size in ((bridge + DVPD, 8), (switch_at, 1), (bridge + OAW, 1)):
            after[at:at + size] = state[at:at + size]
        if after != state or set(self.reports) - {3}:
            raise x.Halt("the vote changed something else: %s" % [
                hex(at) for at in range(S_SIZE) if after[at] != state[at]][:8])
        return got


SWITCH_C = 0x37DA + 0xB70                    # the shift of Bridge2 between the layouts; a wrong one stops the run


def text(case, got):
    kind, value, switch, oaw = case
    return "\t".join(map(str, (kind, value, switch, oaw, "%x" % got[0], "%016x" % got[1], *got[2:])))


def run(rig, name):
    out = []
    for case in CASES:
        try:
            out.append(rig.vote(name, case))
        except (x.Halt, x.Panicked) as stop:
            out.append((0, 0, "stopped: %s" % stop))
    return out


def anchors(image):
    for name, (handler, table, delay, bridge_votes, inner, _, _) in LAYOUTS.items():
        for word, arm in ((118, delay), (95, bridge_votes)):
            if H.table_target(image, table, word - 20) != arm:
                raise SystemExit("%s: word %d" % (name, word))
        if inner:
            print("0x28cd7a0 word 95:", " ".join("%#x" % H.table_target(image, inner, k) for k in range(6)))
        print("%s %#x..%#x: word 118 at %#x, word 95 at %#x" % (name, *image.exact_fde(handler), delay, bridge_votes))
    if image.relative()[0x64E6AE8] != PARSE or image.relative()[0x64E4EA8] != REPORT:
        raise SystemExit("slots")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    anchors(image)
    rig = Rig(image)
    results = {name: run(rig, name) for name in LAYOUTS}
    for name, rows in results.items():
        for case, a, b in zip(CASES, results["A"], rows):
            if a != b or len(b) != 5:
                raise SystemExit("%s: %s %s %s" % (name, case, a, b))
    table = "\t".join(("vote", "value", "switch", "oaw", "status", "dvpd", "switch_after", "oaw_after", "reports")) + "\n"
    table += "".join(text(case, got) + "\n" for case, got in zip(CASES, results["A"]))
    path = HERE / "oracle.tsv"
    if args.write:
        path.write_text(table)
    elif path.read_text() != table:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    counts = {}
    for case, got in zip(CASES, results["A"]):
        counts[case[0], "%#x" % got[0]] = counts.get((case[0], "%#x" % got[0]), 0) + 1
    print("oracle.tsv rows", len(CASES), "sha256", hashlib.sha256(table.encode()).hexdigest())
    print("the three handlers agree:", " ".join("%s:%s=%d" % (*key, n) for key, n in sorted(counts.items())))
    # Every conditional jump of the arms in 0x28cd7a0 and of the two number functions, turned around.
    sites = [row for start, end in ((0x28CF1D2, 0x28CF26B), (0x28D466E, 0x28D46A5), (CHECK, 0x25D5AB3),
                                    (0x25D5AC0, 0x25D5B71), (PARSE, 0x421E733))
             for row in H.jcc_sites(image, start, end)]
    killed = 0
    for row in sites:
        changed = sum(a != b for a, b in zip(results["A"], run(Rig(image, H.flip(image, row)), "A")))
        killed += changed > 0
        print("turned around %#x: %d rows change" % (row.va, changed))
    print("%d/%d turned jumps change a row" % (killed, len(sites)))


if __name__ == "__main__":
    main()
