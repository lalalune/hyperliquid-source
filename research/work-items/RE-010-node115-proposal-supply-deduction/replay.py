"""RE-010 #3924. Follow arm 49 into the node #115 supply calculation offline."""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

COPIES = (
    ("central", 0x2484830, 0x2436940, 0xB9A, 0xD88),
    ("timed", 0x59DAA80, 0x5951270, 0xB9A, 0xD88),
    ("recording", 0x59DAF10, 0x5951270, 0x170A, 0x18F8),
)
SUPPLY, CREATE, BALANCE, GROW, REPORT = 0x3C47B60, 0x3C348B0, 0x3C3AE00, 0x43BBE20, 0x4524E40
INIT, GUARD = 0x5C87D50, 0x64FD9A8
ALLOC, DEALLOC, COPY = 0x6355830, 0x635DE30, 0x7700000100
SLOTS = {0x64E5BC8: SUPPLY, 0x64E5BD0: CREATE, 0x64E7098: BALANCE, 0x64E6690: GROW,
         0x64E4EA8: REPORT, 0x64DF480: ALLOC, 0x64DF4A0: DEALLOC, 0x64DF9F0: INIT}
BASE = x.HEAP_BASE
STATE, OUT, PAYLOAD, USER = BASE, BASE + 0x2000, BASE + 0x2100, BASE + 0x2200
META, VECTOR, TEXT = BASE + 0x3000, BASE + 0x4000, BASE + 0x5000
KEYS = (bytes(20), bytes(18) + bytes.fromhex("dead"))
MAX = (1 << 64) - 1
LIMIT = MAX - 0x246139CA8000
HEADER = "token issued removed first second enabled deduction title_len error base reports".split()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def cases():
    for token in (0, 1, 2):
        for issued, removed, first, second in (
            (0, 0, 0, 0), (10, 11, 0, 0), (11, 11, 0, 0), (11, 10, 1, 1),
            (1024, 24, 0, 0), (1024, 24, 200, 50), (1024, 24, 999, 1),
            (LIMIT, 0, 1, 2), (LIMIT + 1, 0, 1, 2), (MAX, 0, 0, 0),
            (MAX, MAX, MAX, 1), (MAX, 1, 1 << 63, 1 << 63),
        ):
            left = max(0, issued - removed - first - second)
            for n in sorted({0, 1, max(0, left - 1), left, min(left + 1, MAX), MAX}):
                yield token, issued, removed, first, second, 1, n, 1
            yield token, issued, removed, first, second, 0, MAX, 1
            yield token, issued, removed, first, second, 1, MAX, 101


def run(m, copy, case, cold=False):
    _, entry, drop, mode_at, staking_at = copy
    token, issued, removed, first, second, enabled, deduction, title_len = case
    mem = m.memory
    mem.reset(0x7000)
    m.seen.clear()
    if cold:
        mem.statics.pop(GUARD, None)
    else:
        mem.statics[GUARD] = 0
    put, rd, w = mem.put_bytes, mem.read, mem.write
    spot, staking = STATE + 0x80, STATE + staking_at
    put(STATE, bytes(0x2000))
    w(STATE + mode_at, 1, 2)
    w(spot, 1, 1)
    w(spot + 8, 8, token)
    w(STATE + 0x90 + 0x20, 8, META)
    w(STATE + 0x90 + 0x28, 8, 3)
    put(META, bytes(3 * 0x158))
    w(staking + 0x88, 1, enabled)
    w(staking + 0x90, 8, deduction)
    put(USER, b"u" * 20)
    put(PAYLOAD, bytes(0x60))
    for off, size in ((0, title_len), (24, 1)):
        put(PAYLOAD + off, struct.pack("<QQQ", size, TEXT, size))
    put(TEXT, b"t" * title_len)
    w(PAYLOAD + 0x59, 1, 1)
    # Single-leaf trees. Both scalar maps and the per-address map run the
    # actual token-key comparison. Only the enclosing address lookup is stubbed.
    def leaf(at, leaf_addr, length_at, value):
        put(at, struct.pack("<4Q", 1 << 63, leaf_addr, 0, 1))
        put(leaf_addr, bytes(0x180))
        w(leaf_addr + length_at, 2, 1)
        w(leaf_addr + 8, 8, token)
        w(leaf_addr + 0x60, 8, value)

    leaf(spot + 0x510, BASE + 0x6000, 0xBA, issued)
    leaf(spot + 0x530, BASE + 0x6200, 0xBA, removed)
    events, keys, totals = [], [], []
    allocated = []
    freed = []

    def lookup(cpu):
        require(cpu.regs[x.RDI] == spot + 0x370, "address map")
        key = mem.bytes_at(cpu.regs[x.RSI], 20)
        require(key == KEYS[len(keys)], "fixed address " + key.hex())
        at = BASE + 0x6400 + 0x200 * len(keys)
        leaf(at, at + 0x20, 0x16A, (first, second)[len(keys)])
        keys.append(key)
        cpu.regs[x.RAX] = at

    def initialize(cpu):
        require(cpu.regs[x.RDI] == GUARD and rd(GUARD, 4) == 3, "initial guard")
        mem.statics[GUARD] = 0

    def balance(cpu):
        require(cpu.regs[x.RSI] == staking and mem.bytes_at(cpu.regs[x.RDX], 20) == keys[-1], "balance")
        put(cpu.regs[x.RDI], struct.pack("<4Q", 0, 0, 0, MAX))

    def grow(cpu):
        at = cpu.regs[x.RDI]
        require(rd(at, 8) == rd(at + 16, 8) == 0, "initial growth")
        put(at, struct.pack("<QQ", 4, VECTOR))
        allocated.append(VECTOR)

    def report(cpu):
        require(cpu.regs[x.RDI] == 0 and cpu.regs[x.RSI] == 0x6487478, "report kind/location")
        events.append("report")

    def create(cpu):
        require(cpu.regs[x.RSI] == staking, "creator state")
        events.append("create")
        totals.append(rd(cpu.regs[x.RDX] + 0x50, 8))
        w(cpu.regs[x.RDI], 2, 0x1A2)

    def allocate(cpu):
        require(cpu.regs[x.RDI] == 1, "cloned string size")
        cpu.regs[x.RAX] = TEXT + 0x100 + 16 * len(allocated)
        allocated.append(cpu.regs[x.RAX])

    def memcpy(cpu):
        mem.copy(cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX])
        cpu.regs[x.RAX] = cpu.regs[x.RDI]

    def release(cpu):
        require(cpu.regs[x.RDI] == VECTOR and cpu.regs[x.RSI] == 128 and cpu.regs[x.RDX] == 0, "held drop")
        freed.append(VECTOR)

    def discard(cpu):
        require(rd(cpu.regs[x.RDI], 2) == 0x10A, "eager error")

    m.calls = {drop: discard, 0x4716CC0: lookup}
    m.slots = {INIT: initialize, BALANCE: balance, GROW: grow, REPORT: report, CREATE: create,
               ALLOC: allocate, COPY: memcpy, DEALLOC: release}
    ret = m.run(entry, {x.RDI: OUT, x.RSI: PAYLOAD, x.RDX: USER, x.RCX: STATE})
    require(ret == OUT and SUPPLY in m.seen and len(keys) == 2, "handler/snapshot path")
    require((0x3C48368 in m.seen) == cold and rd(GUARD, 4) == 0, "initialization path")
    require(freed == [p for p in allocated if p == VECTOR], "held ownership")
    tag = rd(OUT, 1)
    require((tag == 11 and len(totals) == 1) or (tag == 15 and not totals), "reply")
    require("create" not in events[:-1] and events.count("report") <= 1, "report order")
    return (rd(OUT + 0x10, 2) if tag == 15 else 0, totals[0] if totals else "-", events.count("report"))


def machine(image, patch=None):
    m = x.Machine(image, patch)
    m.real = {SUPPLY, 0x37C5980}
    m.memory.statics.update(SLOTS)
    m.memory.statics[0x64DF508] = COPY
    return m


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--write", action="store_true")
    write = args.parse_args().write
    image = x.load_image()
    print("Linux x86-64 #115", x.SHA256)
    for start in [c[1] for c in COPIES] + [SUPPLY, 0x37C5980]:
        _, end = image.exact_fde(start)
        offset = image.offset(start)
        body = image.blob[offset:offset + end - start]
        print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for slot, target in SLOTS.items():
        require(image.relative()[slot] == target, hex(slot))
        image.exact_fde(target)
    location = image.location(0x6487478, image.relative())
    require(location == ("l1/src/qtys/impl_wei.rs", 6, 1), "source location")
    print("kind 0", hex(0x64E4EA8), "->", hex(REPORT), hex(0x6487478), *location)
    require(image.exact_fde(SUPPLY) == (SUPPLY, 0x3C484EE), "supply FDE")
    print("supply FDE 0x3c47b60..0x3c484ee", len(x.decode_range(image, SUPPLY, 0x3C484EE)), "instructions")
    inputs = list(cases())
    expected = None
    for copy in COPIES:
        role, entry, *_ = copy
        require(image.exact_fde(entry)[1] == entry + 1154, role)
        m = machine(image)
        results = [run(m, copy, case) for case in inputs]
        require(expected is None or results == expected, role)
        expected = results
        print(role, hex(entry), len(results), "cases", sum(r[2] for r in results), "reports",
              sum(r[0] == 0xC3 for r in results), "supply errors",
              sum(r[0] == 0x158 for r in results), "title errors",
              sum(r[0] == 0 for r in results), "creator calls")
    m = machine(image)
    require([run(m, COPIES[0], c, cold=True) for c in inputs] == expected, "initial guard")
    print("central with the original guard and an initialization stub", len(inputs), "unchanged")
    rows = [HEADER] + [case + result for case, result in zip(inputs, expected)]
    data = "".join("\t".join(map(str, row)) + "\n" for row in rows).encode()
    for va, old, new, why in (
        (0x3C48383, 0x43, 0x42, "invert exclusion floor"),
        (0x3C483A3, 0x87, 0x83, "reject exact token-1 limit"),
        (0x3C483F1, 0x45, 0x44, "invert enabled gate"),
        (0x3C483F6, 0x73, 0x77, "report equality"),
        (0x3C4842B, 0x30, 0x38, "misplace proposal base"),
    ):
        require(image.blob[image.offset(va)] == old, why)
        m = machine(image, {va: new})
        changed = sum(run(m, COPIES[0], c) != result for c, result in zip(inputs, expected))
        require(changed > 0, why)
        print("control", hex(va), why, changed, "changed")
    path = HERE / "cases.tsv"
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "cases.tsv")
    print("verified", len(inputs) * len(COPIES), "entry-to-supply replays")


if __name__ == "__main__":
    main()
