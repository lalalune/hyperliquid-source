#!/usr/bin/env python3
"""RE-011 #3917: the global vote fff sets the Bridge2 member r, whose word i withdraw3 of #115 leaves in the bridge.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each vote runs through
the three vote_global.rs handlers 0x28cd7a0, 0x538cd30 and 0x5397b50 from entry to return, with the machine of
RE-011-i3917-bridge-switch-votes, and the whole exchange state is compared before and after.

    python3 -B research/work-items/RE-011-i3917-bridge-reserve-vote/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("switch_votes", HERE.parent / "RE-011-i3917-bridge-switch-votes/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
x, H = V.x, V.H

WORD = 119
ARMS = {"A": 0x28D0D58, "B": 0x53902D4, "C": 0x539B0F4}
# The arm up to its stores, for the turned jumps.
SPAN = (0x28D0D58, 0x28D0D95)
# withdraw3 and its two twins: the tag of r, then the word that is added to the amount.
READERS = {0x2C3EF95: "80b9a00b000000", 0x2C3EFA2: "4c8bb1a80b0000", 0x5597C45: "80b91017000000",
           0x5597C52: "4c8bb118170000", 0x559E505: "80b9a00b000000", 0x559E512: "4c8bb1a80b0000"}
LIMIT = 0x0CCCCCCCCCCCCCCC
VALUES = (0, 1, 2, 5_000_000, LIMIT - 1, LIMIT, LIMIT + 1, 1 << 63, (1 << 64) - 1)
BEFORE = (None, (3, 4))
CASES = [(before, None) for before in BEFORE] + [(before, (i, a)) for before in BEFORE for i in VALUES for a in VALUES]


class Rig(V.Rig):
    def reserve(self, name, before, vote):
        """(status, detail or None, r after); any other change of the state stops the run."""
        handler, at = V.LAYOUTS[name][0], V.LAYOUTS[name][5]
        self.begin()
        mem = self.memory
        mem.reset()
        state = bytearray(b"\x5a" * V.S_SIZE)
        state[at:at + 24] = struct.pack("<QQQ", before is not None, *(before or (7, 8)))
        mem.put_bytes(V.S, bytes(state))
        kept = set(self.live)
        # The tag is one bit of its word: the other 63 are set here.
        mem.put_bytes(H.VOTE, H.words(WORD, (1 << 64) - 2 + (vote is not None), *(vote or (9, 10))) + b"\x5a" * 32)
        mem.put_bytes(H.OUT, b"\xa5" * 0x70)
        self.run(handler, {x.RDI: H.OUT, x.RSI: H.VOTE, x.RDX: V.S})
        self.finish(kept)
        after = bytearray(mem.bytes_at(V.S, V.S_SIZE))
        tag, i, a = struct.unpack_from("<QQQ", after, at)
        after[at:at + 24] = state[at:at + 24]
        if after != state or tag > 1:
            raise x.Halt("the vote changed something else")
        detail = mem.read(H.OUT + 8, 8)
        return mem.read(H.OUT, 2), None if detail == 0xA5A5A5A5A5A5A5A5 else detail, (i, a) if tag else None


def text(row):
    return "-" if row is None else "%d:%d" % row


def run(rig, name):
    out = []
    for case in CASES:
        try:
            out.append(rig.reserve(name, *case))
        except (x.Halt, x.Panicked) as stop:
            out.append((0, None, "stopped: %s" % stop))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    for name, arm in ARMS.items():
        if H.table_target(image, V.LAYOUTS[name][1], WORD - 20) != arm:
            raise SystemExit("%s: another arm" % name)
        print("%s %#x..%#x: word %d at %#x" % (name, *image.exact_fde(V.LAYOUTS[name][0]), WORD, arm))
    for va, code in READERS.items():
        if image.blob[image.offset(va):][:len(code) // 2].hex() != code:
            raise SystemExit("withdraw3 differs at %#x" % va)
    print("withdraw3 reads r and its word i at", " ".join("%#x" % va for va in READERS))
    rig = Rig(image)
    results = {name: run(rig, name) for name in ARMS}
    for name, rows in results.items():
        for case, a, b in zip(CASES, results["A"], rows):
            if a != b or not a[0]:
                raise SystemExit("%s: %s %s %s" % (name, case, a, b))
    table = "before\tvote\tstatus\tdetail\tafter\n" + "".join(
        "%s\t%s\t%x\t%s\t%s\n" % (text(before), text(vote), status, "-" if detail is None else detail, text(after))
        for (before, vote), (status, detail, after) in zip(CASES, results["A"]))
    path = HERE / "oracle.tsv"
    if args.write:
        path.write_text(table)
    elif path.read_text() != table:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    counts = {}
    for status, _, _ in results["A"]:
        counts[status] = counts.get(status, 0) + 1
    print("oracle.tsv rows", len(CASES), "sha256", hashlib.sha256(table.encode()).hexdigest())
    print("the three handlers agree:", " ".join("%#x=%d" % row for row in sorted(counts.items())))
    sites, killed = H.jcc_sites(image, *SPAN), 0
    for row in sites:
        changed = sum(a != b for a, b in zip(results["A"], run(Rig(image, H.flip(image, row)), "A")))
        killed += changed > 0
        print("turned around %#x: %d rows change" % (row.va, changed))
    print("%d/%d turned jumps change a row" % (killed, len(sites)))
    if killed != len(sites) or len(sites) != 4:
        raise SystemExit("a control is not detected")


if __name__ == "__main__":
    main()
