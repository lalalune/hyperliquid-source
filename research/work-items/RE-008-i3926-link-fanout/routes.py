# SPDX-License-Identifier: MIT
"""Synthetic ordered links, using the repository's static instruction model."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

TABLE = x.HEAP_BASE
ROWS = TABLE + 0x1000
SET = TABLE + 0x2000
FRAME = TABLE + 0x3000
LINK = TABLE + 0x4000
SINGLE = 0x57E77F0
SEARCH = 0x57F7020
ENTRY = 0x57E7B00
NEXT = 0x5133B60
PUSH = 0x581AAB0
SEC = 0x123456789
NANO = 987654321


def require(ok, what):
    if not ok:
        raise ValueError(what)


def run(image, form, capacities, traced, patches=None, to=None):
    machine = x.Machine(image, patches)
    mem = machine.memory
    reads, clocks, releases = [], [], []
    n = len(capacities)

    def put(addr, value):
        mem.write(addr, 8, value)

    def key(i):
        return (i + 1).to_bytes(20, 'big')

    # A 33-link tree has 10, 10, 11 leaf entries and two internal separators.
    if form == "tree":
        put(TABLE, 1 << 63)
        put(TABLE + 8, ROWS if n else 0)
        put(TABLE + 24, n)
        mem.write(ROWS + 406, 2, n if n <= 11 else 2)
        if n > 11:
            require(n == 33, "tree fixture length")
            put(TABLE + 16, 1)
            for j, length in enumerate((10, 10, 11)):
                leaf = ROWS + 512 * (j + 1)
                put(ROWS + 408 + j * 8, leaf)
                put(leaf + 176, ROWS)
                mem.write(leaf + 404, 2, j)
                mem.write(leaf + 406, 2, length)
    else:
        head = 6 if form == "wrapped" and n else 0
        put(TABLE, 8)
        put(TABLE + 8, ROWS)
        put(TABLE + 16, head)
        put(TABLE + 24, n)
    put(FRAME, 1)
    put(FRAME + 8, 1)
    if traced:
        put(TABLE + 32, SET)
        put(TABLE + 48, len(traced))
        mem.write(SET + 230, 2, len(traced))
        for j, i in enumerate(traced):
            mem.put_bytes(SET + 8 + 20 * j, key(i))
    for i, value in enumerate(capacities):
        link = LINK + i * 0x1000
        if form == "tree":
            if n <= 11:
                page, idx = ROWS, i
            elif i in (10, 21):
                page, idx = ROWS, i // 11
            else:
                page, idx = ROWS + 512 * (i // 11 + 1), i % 11
            addr = page + 184 + 20 * idx
            sender = page + 16 * idx
        else:
            addr = ROWS + 40 * ((head + i) % 8)
            sender = addr + 24
        mem.put_bytes(addr, key(i))
        put(sender, link)
        put(sender + 8, 100 + i)
        put(link + 0x1e0, value)
        put(link + 0x80, link + 0x400)
        put(link + 0x88, i % 32)
        put(link + 0x110, 1 if i % 2 else 0)

    def now(m):
        clocks.append(m.regs[x.RDI])
        m.regs[x.RAX] = SEC + len(clocks) - 1
        m.regs[x.RDX] = NANO
        m.keep_rdx = True

    def compare(m):
        require(m.regs[x.RDX] == 20, "address size")
        a, b = (mem.bytes_at(m.regs[r], 20) for r in (x.RDI, x.RSI))
        # The targeted path also compares addresses to find the link before now().
        if clocks:
            reads.append((int.from_bytes(a, "big"), int.from_bytes(b, "big")))
        m.regs[x.RAX] = ((a > b) - (a < b)) & 0xffffffff

    def release(m):
        releases.append(mem.read(m.regs[x.RDI], 8))

    machine.real = {NEXT, PUSH, SEARCH}
    machine.calls[0x5C842E0] = now
    mem.statics.update({0x64DFB50: 0x10001, 0x64E4CB8: 0x10002})
    machine.slots.update({0x10001: compare, 0x10002: release})
    if to is None:
        machine.run(ENTRY, {x.RDI: TABLE, x.RSI: FRAME})
        selected = range(n)
    else:
        dest = TABLE + 0x2800
        mem.put_bytes(dest, key(to))
        machine.run(SINGLE, {x.RDI: TABLE, x.RSI: dest, x.RDX: FRAME})
        selected = [to] if to < n else []
    require(clocks == ([1] if selected or to is None else []), "monotonic time")
    expected = []
    for i in selected:
        for j in traced:
            expected.append((i + 1, j + 1))
            if i <= j:
                break
    require(reads == expected, f"key comparisons {reads} vs {expected}")
    accepted = []
    for i, value in enumerate(capacities):
        link = LINK + i * 0x1000
        block = link + 0x400
        sent = int(i in selected and value >= 2 and value % 2 == 0)
        require(mem.read(link + 0x1e0, 8) == value - 2 * sent, "permits")
        require(mem.read(link + 0x88, 8) == i % 32 + sent, "tail")
        require(mem.read(block + 784, 8) == sent << (i % 32), "ready bits")
        require(mem.read(link + 0x110, 8) == (1 + 2 * sent if i % 2 else 0), "wake state")
        addr = block + 24 * (i % 32)
        if mem.read(block + 784, 8):
            require((mem.read(addr, 8), mem.read(addr + 8, 8), mem.read(addr + 16, 4))
                    == (FRAME, SEC, NANO), "frame and time")
            accepted.append(i)
        else:
            require(mem.bytes_at(addr, 24) == bytes(24), "refused message")
    require(mem.read(FRAME, 8) == len(accepted), "strong count")
    require(releases == ([] if accepted else [FRAME]), "last release")
    require((NEXT in machine.seen) == (form == "tree" and to is None), "tree path")
    require((SEARCH in machine.seen) == (form != "tree" and to is not None), "ring lookup")
    require((PUSH in machine.seen) == bool(accepted), "queue path")
    return accepted, len(reads)


def check_slots(image):
    slots = {slot: (kind, addend, index) for slot, kind, addend, index in image.relocations()
             if slot in (0x64E4CB8, 0x64DFB50)}
    require(slots[0x64E4CB8] == (8, 0x5A8E7C0, 0), "last release slot")
    kind, addend, index = slots[0x64DFB50]
    require((kind, addend) == (6, 0), "comparison relocation")
    dynsym = image.named[".dynsym"]["offset"] + 24 * index
    start = image.named[".dynstr"]["offset"] + int.from_bytes(image.blob[dynsym:dynsym + 4], "little")
    require(image.blob[start:start + 7] == b"memcmp\0", "comparison import")


def check(image):
    check_slots(image)
    for entry, size in [(SINGLE, 771), (SEARCH, 492), (ENTRY, 1050), (PUSH, 505), (NEXT, 552), (0x4FC2970, 1465)]:
        require(image.exact_fde(entry) == (entry, entry + size), "FDE extent")
    for entry, targets in [(ENTRY, [0x5C842E0, NEXT, PUSH, 0x63F0A50]),
                           (SINGLE, [SEARCH, 0x5C842E0, PUSH, 0x63F0A50])]:
        body = x.decode_range(image, *image.exact_fde(entry))
        require([r.target for r in body if r.op == "call"] == targets, "direct calls")
    calls = x.decode_range(image, *image.exact_fde(0x4FC2970))
    edges = [i for i, r in enumerate(calls) if r.op == "call" and r.target == ENTRY]
    require([calls[i].va for i in edges] == [0x4FC2AD2, 0x4FC2BE2], "caller")
    for i, count in zip(edges, (3, 2)):
        table, frame = calls[i - count], calls[i - 1]
        require(table.op == "lea" and table.a == ("r", x.RDI)
                and table.b == ("m", x.RBX, None, 1, 0x6b0, False), "table address")
        require(frame.op == "mov" and frame.a == ("r", x.RSI) and frame.b == ("r", x.R15), "frame address")
    rows = []
    mixed = [0, 2, 3, 4, 1, 6]
    for form in ("ring", "wrapped", "tree"):
        cases = [[], [0, 1, 3], [2, 4, 6], mixed]
        if form == "tree":
            cases.append((mixed * 6)[:33])
        for codes in cases:
            for traced in ([], [1, 4]):
                delivered = []
                for to in [None, *range(len(codes) + 1)]:
                    received, probes = run(image, form, codes, traced, to=to)
                    if to is None:
                        fanout = received
                        print(form, len(codes), traced, received, probes)
                    else:
                        delivered.extend(received)
                    gates = "".join(map(str, codes)) or "-"
                    accepted = ",".join(map(str, received)) or "-"
                    destination = "*" if to is None else str(to)
                    rows.append(f"{form}\t{gates}\t{str(bool(traced)).lower()}\t{destination}\t{accepted}\n")
                require(delivered == fanout, "individual sends differ from broadcast")
    for site, old, new, why in (
        (0x57E7D45, 0x74, 0x75, "key comparisons"),
        (0x57E7DA3, 0x85, 0x84, "permits"),
        (0x57E7DB5, 0xfe, 0xff, "permits"),
        (0x57E7CD2, 0x30, 0x34, "frame and time"),
        (0x57E7DF6, 0x02, 0x01, "wake state"),
        (0x57E7E80, 0x08, 0x00, "strong count"),
    ):
        require(image.blob[image.offset(site)] == old, "control site")
        try:
            run(image, "tree", mixed, [1, 4], {site: new})
        except ValueError as error:
            require(str(error).startswith(why), str(error))
            print(hex(site), why, "detected")
        else:
            raise ValueError(f"undetected change at {site:#x}")

    require(len(rows) == 190, "case count")
    print("190 cases: 26 broadcasts, 138 addressed hits and 26 misses")
    return "".join(rows)


if __name__ == "__main__":
    data = check(x.load_image())
    require(data == Path(__file__).with_name("cases.tsv").read_text(), "recorded deliveries")
