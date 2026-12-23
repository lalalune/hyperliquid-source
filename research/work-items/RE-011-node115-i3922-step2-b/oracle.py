# SPDX-License-Identifier: MIT
"""Execute only the #115 reader in the existing static interpreter on synthetic token lists."""
import struct
import sys
from build import BUILDER

sys.path.insert(0, str(BUILDER))
from emulate import SysTxRunner, x

VA = 0x2a35640


class View:
    def __init__(self, node):
        self.node = node
        self.blob = node.d

    def relative(self):
        return {k: v for k, v in self.node.rel.items() if isinstance(v, int)}

    def offset(self, va):
        for start, length, pos in self.node.seg:
            if start <= va < start + length:
                return va - start + pos
        raise x.EvidenceError(hex(va))


def cases():
    # '-' absent, '+' equal, and a hex byte for each deliberately unequal byte index.
    base = ['-', '+', '---', '--+', '-++', '++', '+-', '-' * 255 + '+', '-' * 256 + '+']
    for rows in base:
        for native in sorted({-1, len(rows), rows.find('+'), rows.rfind('+')}):
            yield rows, native
    for index in range(20):
        yield f'{index:02x}+', 1
        yield f'{index:02x}', -1
    yield '', -1


def tokens(rows, key):
    while rows:
        if rows[0] in '+-':
            yield key if rows[0] == '+' else None
            rows = rows[1:]
        else:
            other = bytearray(key)
            other[int(rows[:2], 16)] ^= 1
            yield bytes(other)
            rows = rows[2:]


def run(node, patches=None, selected=None):
    machine = SysTxRunner(View(node), patches).m
    machine.real = {0x5c84210}  # Timespec subtraction only
    mem = machine.memory
    base = x.HEAP_BASE
    lock, meta, table = base + 0x200, base + 0x1100, base + 0x2000
    capture, key_at, site = base + 0x40, base + 0x80, base + 0x100
    site_bytes = struct.pack('<QQQ', 0, 0x5eb259, 19)
    samples, records = [], []

    def sample(m):
        samples.append(m.regs[x.RDI])
        m.regs[x.RAX] = 0

    def record(m):
        assert m.regs[x.RDI] == lock + 0x28
        assert mem.bytes_at(m.regs[x.RSI], 24) == site_bytes
        assert mem.read(lock + 0x6a8, 8) == 0
        records.append(struct.unpack('<d', struct.pack('<Q', m.xmm[0] & ((1 << 64) - 1)))[0])

    def clock(m):
        m.keep_rdx = True
        m.regs[x.RAX], m.regs[x.RDX] = 10, next(times)

    machine.calls = {0x5c842e0: clock}
    machine.slots.update({0x1562120: sample, 0x4771f70: record})
    results = []
    for rows, native, tracking in selected or [(r, n, t) for r, n in cases() for t in range(3)]:
        # Tracking modes: disabled, no waiting writer, writer already waiting.
        mem.reset(0x20000)
        machine.seen.clear()
        samples.clear()
        records.clear()
        times = iter([0, 0, 0, 250, 300])
        key = bytes(range(1, 21))
        entries = list(tokens(rows, key))
        mem.put_bytes(base, bytes([0xa5]) * 32)
        mem.put_bytes(capture, struct.pack('<QQQ', lock, key_at, site))
        mem.put_bytes(key_at, key)
        mem.put_bytes(site, site_bytes)
        mem.put_bytes(lock, bytes(0xb28))
        mem.write(lock + 0x128, 4, 0 if tracking else 10**9)
        mem.write(lock + 0x118, 8, int(tracking == 2))
        mem.write(lock + 0x6a0, 1, 1)
        mem.write(lock + 0xb20, 1, int(tracking == 2))
        mem.write(lock + 0xb00, 8, meta)
        mem.put_bytes(meta, bytes(0xc0))
        mem.write(meta + 0x80, 8, int(native >= 0))
        mem.write(meta + 0x88, 8, native)
        mem.put_bytes(meta + 0xa8, struct.pack('<QQQ', len(entries), table, len(entries)))
        for i, entry in enumerate(entries):
            at = table + i * 0x158 + 0x12c
            mem.write(at, 1, int(entry is not None))
            mem.put_bytes(at + 1, entry or key)  # absent rows have matching inactive payloads
        machine.run(VA, {x.RDI: base, x.RSI: capture})
        assert mem.read(lock + 0x6a8, 8) == 0 and mem.bytes_at(base + 20, 12) == b'\xa5' * 12
        assert (0x2a358cd if tracking else 0x2a35751) in machine.seen
        assert not machine.seen.intersection({0x2a35cd3, 0x2a35ce2})
        assert samples == ([50] if tracking == 2 else [])
        assert records == ([250 / 1e9] if tracking == 2 else [])
        results.append(dict(rows=rows, native=native, tracking=tracking,
                            target=mem.bytes_at(base, 20).hex(), sample=samples[:], delay=records[:]))
    return results
