# SPDX-License-Identifier: MIT
"""RE-012 #11361 static budget and singleton usage lookup."""
import platform
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

image = x.load_image()
rel = image.relative()
slots = (0x64e71a8, 0x64e77d8, 0x64e4ea8)
user = bytes(range(20))
exchange = x.HEAP_BASE + 0x10000
entry = exchange + 0x6000
dex = entry + 0x1000
MAX = 2**64 - 1


def check(ok, label):
    if not ok:
        raise ValueError(label)


def configure(m, fold, volumes, charged, reserved, key=user):
    mem = m.memory
    mem.statics.update({s: rel[s] for s in slots})
    # Model initialized lazy storage, not the pre-init ELF.
    for base, offsets in [(rel[slots[0]], (8, 40, 48, 56, 64)),
                          (rel[slots[1]], (16, 24, 32)), (0x64fda80, (120, 96))]:
        for off in offsets:
            mem.statics[base + off] = 0
    mem.write(exchange + 0x14e8, 8, int(key is not None))
    mem.write(exchange + 0x14e0, 8, entry)
    mem.put_bytes(entry + 72, key or user)
    mem.write(entry + 16, 8, charged)
    mem.write(entry + 48, 8, reserved)
    mem.put_bytes(entry + 56, struct.pack("<iII", 1, 2, 3))
    mem.write(exchange + 0x4b68, 8, 1 << 63)
    mem.write(exchange + 0x4b70, 8, 0)
    mem.write(exchange + 0x1338, 8, dex)
    mem.write(exchange + 0x1340, 8, len(volumes))
    events = []

    def volume(cpu):
        r = cpu.regs
        check(r[x.RDI] == exchange and mem.bytes_at(r[x.RSI], 20) == user, "fold")
        events.append("fold")
        r[x.RAX] = fold

    def lookup(cpu):
        r = cpu.regs
        i = events.count("dex")
        check(r[x.RDI] == dex + i*0x510 + 96 and mem.bytes_at(r[x.RSI], 20) == user, "dex")
        events.append("dex")
        ptr = dex + i*0x510 + 256
        mem.write(ptr + 96, 8, volumes[i] or 0)
        r[x.RAX] = ptr if volumes[i] is not None else 0

    m.real = {0x2a8a600, 0x2b91990}
    m.calls.update({0x2a8b0a0: volume, 0x4716be0: lookup})
    m.slots[rel[slots[2]]] = lambda cpu: events.append("overflow")
    return events


def run(fold, volumes, charged, reserved, key=user, patches=None):
    m = x.Machine(image, patches)
    events = configure(m, fold, volumes, charged, reserved, key)
    out = x.HEAP_BASE
    m.memory.put_bytes(out + 128, user)
    result = m.run(0x2b91990, {x.RDI: out, x.RSI: exchange, x.RDX: out + 128})
    check(result == out, "return")
    total = 0
    expected = ["fold"]
    for val in volumes:
        expected.append("dex")
        total += val or 0
        if total > MAX:
            expected.append("overflow")
            total = MAX
    if total + fold > MAX:
        expected.append("overflow")
    total = min(MAX, total + fold)
    check(events == expected, "events")
    delta = charged - reserved if key == user else 0
    stamp = (1, 2, 3) if key == user else (0, 0, 0)
    raw = m.memory.bytes_at(out, 44)
    check(raw == struct.pack("<4QiII", total, max(delta, 0), 10000 + total//100,
                             max(-delta, 0), *stamp), "budget")
    return raw.hex(), events, m


def dump(starts, seen):
    print("RE-012 #11361 Linux x86-64 #115", x.SHA256)
    print("Python", platform.python_version(), "Capstone", capstone.__version__)
    ranges = [image.exact_fde(a) for a in starts]
    for bounds in ranges:
        print("FDE %#x..%#x" % bounds)
    for slot in slots:
        print("RELATIVE %#x -> %#x" % (slot, rel[slot]))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc in sorted(seen):
        pos = image.offset(pc)
        i = next(md.disasm(image.blob[pos:pos+16], pc, count=1))
        check(any(a <= pc and pc+i.size <= b for a, b in ranges), "FDE")
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


if __name__ == "__main__":
    cases = [(98, [1, None, 2], 142, 100, user), (99, [], 7, 107, user),
             (100, [], 7, 7, user), (0, [], MAX, 0, None),
             (1, [MAX, 1], MAX, 0, user), (MAX, [], 0, MAX, user)]
    for j in range(20):
        wrong = bytearray(user)
        wrong[j] ^= 1
        cases.append((98, [2], 142, 100, bytes(wrong)))
    seen = set()
    for case in cases:
        raw, events, m = run(*case)
        seen.update(m.seen)
        print("PASS", case[:4], case[4].hex() if case[4] else "empty", raw, events, m.steps)
    dump([0x2b91990, 0x2a8a600], seen)
    for addr, old, new in [(0x2a8a6ee, 8, 0), (0x2b91af3, 40, 8),
                           (0x2b91cea, 16, 17), (0x2b91a59, 96, 88)]:
        check(image.blob[image.offset(addr)] == old, "control site")
        try:
            run(*cases[0], patches={addr: new})
        except ValueError as e:
            check(str(e) == "budget", "control reason")
            print("REJECT %x %02x->%02x" % (addr, old, new), e)
        else:
            raise ValueError("missed corruption")
