#!/usr/bin/env python3
"""Check the search for code in node #115 that removes a row from Locus `ust`.

    check.py            fast checks (about a minute)
    check.py --reach    print reach.tsv

1. follow.sites() gives the address sites of sites.tsv, and the direct writes to
   the length word are those listed here.
2. Sites that took at most 3,000 steps are followed again and must give the same
   row; `follow.py 40000000 0 1` gives the full table in some hours.
3. Every instruction that wrote the length word of a followed map is listed here
   with its bytes; those on a map with 0x60-byte entries store len + 1.
4. Controls: started on the maps that 0x3be8660 does shrink, the same follower
   reports the writes of the smaller length.
5. The calls in which 0x3be8660 gets `ust`, and what it does with it.
6. reach.tsv: which action handlers reach a writer of
   RE-010-i11358-locus-ust-writers through direct calls and relocated slots.
Static: nothing is executed. Needs capstone.
"""
import bisect
import collections
import csv
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import follow  # noqa: E402

ITEMS = HERE.parent
LENGTH = (0x978, 0x14E8)
# Stores of 8 bytes or more that cover the length word, relative to a base that is not rsp.
DIRECT = {
    0x2FC30A3: "0x2fc21d0: the constructor that 0x332c430 (state file) calls for a new Locus",
    # A future: the same base has its state byte at +0x958 and a flag at +0x960.
    0x15C5C8B: "0x15c5390", 0x15C5E0D: "0x15c5390",
    0x17388C1: "0x1737fc0", 0x1738A46: "0x1737fc0",
    0x2B0D539: "0x2b0cc50", 0x2B0DAD4: "0x2b0cc50",
    0x2AFABC5: "0x2afa140, state byte at +0x998",
    0x5A5EE6B: "0x5a5e290, state bytes at +0x959 and +0x978", 0x5A5F05B: "0x5a5e290",
    # Another structure: a byte at the capacity or length word, or a null entry pointer.
    0x5D86530: "0x5d85480 stores a byte to +0x978 (0x5d859a5)",
    0x5DCD47B: "0x5dcd270 stores a byte to +0x968 (0x5dcd3d1)",
    0x60E9D22: "0x60e8ab0 sets +0x968 to +0x980 to zero (0x60e9cc6, 0x60e9d17)", 0x60EA8C6: "0x60e8ab0",
}
# Instructions that stored to word +0x10 of a followed map.
LENGTH_WRITES = {
    0x26F6D8A: ("49ffc74c897b10", 3, "insert, 0x60-byte entries: inc r15; [rbx+0x10] = r15"),
    0x4EF560F: ("48ffc348895a10", 3, "insert, 0x60-byte entries: inc rbx; [rdx+0x10] = rbx"),
    0x26F7754: ("49ffc74c897b10", 3, "insert, 0x70-byte entries, another map: inc r15"),
    0x4EF5ED5: ("48ffc549896d10", 3, "insert, 0x70-byte entries, another map: inc rbp"),
    0x26D8CC8: ("49ff442410", 0, "B-tree insert: inc [r12+0x10]"),
    0x26DE912: ("49ff442410", 0, "B-tree insert"),
    0x51EF498: ("49ff442410", 0, "B-tree insert"),
    0x51F1168: ("49ff442410", 0, "B-tree insert"),
    0x51F2A52: ("49ff442410", 0, "B-tree insert"),
    0x299C55E: ("49ffc74d897e10", 3, "0x299c4f0: push of a 0x58-byte entry"),
    0x299C60A: ("4d896610", 0, "0x299c4f0: the same push"),
    0x299C6A6: ("4d896610", 0, "0x299c4f0: the same push"),
    0x15D296A: ("4d896608", 0, "0x15d28b0: below the future 0x15c5390"),
    0x15D2BD0: ("4d896608", 0, "0x15d28b0"),
    0x15E8885: ("4c896b08", 0, "0x15e83a0: below the future 0x15c5390"),
    0x16F9204: ("c60003", 0, "0x16f7ec0: a state byte below the future 0x1737fc0"),
    0x2B44990: ("c60003", 0, "0x2b43290: a state byte below the future 0x2b0cc50"),
    0x5A5FD8C: ("c60001", 0, "0x5a5e290: a state byte of the future itself"),
    0x5A6042F: ("8801", 0, "0x5a5e290: a state byte of the future itself"),
}
# function, register with the map, the store of the smaller length, what is removed
CONTROLS = [
    (0x4715A10, "rsi", 0x3ED564F, "swap_remove, 0x60-byte entries with a u64 key"),
    (0x3ED4360, "rsi", 0x3ED44AF, "remove from the agent map at +0x90"),
    (0x4715F30, "rsi", 0x3ED5C0F, "remove from the map at +0xd8"),
]
CALLS = {0x3ED26E0: "lookup in the index table", 0x4717440: "hash"}


def eligible(rows):
    return [r for r in rows if int(r["steps"]) <= 3000]


def graph():
    """callee sets of every function: call/jmp rel32 to a function start, call through a relocated slot"""
    base, text = follow.TVA, follow.TB
    out = collections.defaultdict(set)

    def add(site, target):
        out[follow.STARTS[bisect.bisect_right(follow.STARTS, site) - 1]].add(target)

    for opcode in (b"\xe8", b"\xe9"):
        o = text.find(opcode)
        while 0 <= o < len(text) - 5:
            t = base + o + 5 + struct.unpack_from("<i", text, o + 1)[0]
            if t in follow.ENDS:
                add(base + o, t)
            o = text.find(opcode, o + 1)
    o = text.find(b"\xff\x15")
    while 0 <= o < len(text) - 6:
        t = follow.REL.get(base + o + 6 + struct.unpack_from("<i", text, o + 2)[0])
        if t:
            add(base + o, t)
        o = text.find(b"\xff\x15", o + 1)
    return out


def reach():
    calls = graph()
    with open(ITEMS / "RE-010-i11358-locus-ust-writers/writers.tsv") as f:
        writers = {int(r["function"], 16) for r in csv.DictReader(f, delimiter="\t") if r["writes"] != "-"}
    with open(ITEMS / "RE-010-i11358-multi-sig-inner-ledgers/arms.tsv") as f:
        arms = [r for r in csv.DictReader(f, delimiter="\t") if r["switch"] == "replay"]
    rows = ["arm\ttag\thandler\tfunctions\twriters"]
    for arm in arms:
        start = int(arm["inner"], 16) or int(arm["ordinary"], 16)
        seen, todo = {start}, [start]
        while todo:
            for t in calls[todo.pop()] - seen:
                seen.add(t)
                todo.append(t)
        found = ",".join(map(hex, sorted(seen & writers))) or "-"
        rows.append("%s\t%s\t%#x\t%d\t%s" % (arm["arm"], arm["tag"], start, len(seen), found))
    return "\n".join(rows) + "\n"


def main():
    sys.setrecursionlimit(20000)
    if "--reach" in sys.argv:
        sys.stdout.write(reach())
        return
    with open(HERE / "sites.tsv") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    sites, writes = follow.sites()
    if [(hex(s[0]), hex(s[1])) for s in sites] != [(r["function"], r["site"]) for r in rows]:
        sys.exit("the address sites differ")
    direct = set()
    for _, address, disp, _ in writes:
        ins = next(follow.md.disasm(bytes(follow.rd(address, 15)), address))
        size = ins.operands[0].size
        if size >= 8 and any(disp <= word < disp + size for word in LENGTH):
            direct.add(address)
    if direct != set(DIRECT):
        sys.exit("direct writes of the length: %s" % sorted(map(hex, direct)))

    by_site = {s[1]: s for s in sites}
    again = eligible(rows)
    for r in again:
        s = by_site[int(r["site"], 16)]
        events, steps = follow.run(s[0], s[1] + s[3].size, s[3].reg_name(s[3].operands[0].reg), s[2])
        if follow.row(s, events, steps) != list(r.values()):
            sys.exit("%s differs" % r["site"])

    seen = {int(a, 16) for r in rows for a in r["length_writes"].split(",") if a != "-"}
    if seen != set(LENGTH_WRITES):
        sys.exit("length writes: %s" % sorted(map(hex, seen ^ set(LENGTH_WRITES))))
    for address, (code, before, what) in LENGTH_WRITES.items():
        if bytes(follow.rd(address - before, len(code) // 2)).hex() != code:
            sys.exit("%#x: %s" % (address, what))

    for function, register, store, what in CONTROLS:
        events, _ = follow.run(function, None, register, 0)
        if not any(e[0] == "write" and e[2] == store and e[4] == "map+0x10" for e in events):
            sys.exit("control %#x: %s not found" % (store, what))

    # 0x3be8660 gets `ust` in rdx; nothing below it writes to the map or its entries.
    events, _ = follow.run(0x3BE8660, None, "rdx", 0)
    bad = [e for e in events if e[0] in ("write", "dwrite", "escape", "budget", "recursion", "depth")]
    if bad:
        sys.exit("0x3be8660: %s" % bad[:3])
    if (HERE / "reach.tsv").read_text(encoding="utf-8") != reach():
        sys.exit("reach.tsv differs")

    unfinished = sum(r["finished"] == "no" for r in rows)
    print("%d sites in %d functions, %d followed to the end; %d followed again with the same result"
          % (len(rows), len({r["function"] for r in rows}), len(rows) - unfinished, len(again)))
    print("%d instructions wrote the length word, none lowers it on a map with 0x60-byte entries; %d direct writes"
          % (len(seen), len(direct)))
    print("%d controls: real removals are reported; 0x3be8660 only reads `ust`" % len(CONTROLS))
    print("reach.tsv reproduced")


if __name__ == "__main__":
    main()
