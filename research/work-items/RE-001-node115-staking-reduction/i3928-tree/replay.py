"""Run the ring regression, then compare sentinel-backed projections offline."""
from pathlib import Path
import runpy
from struct import pack, pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory

here = Path(__file__).parent
ring = runpy.run_path(str(here.parent/'i3928-ring/replay.py'))
image, decoder, x = (ring[k] for k in ('image', 'decoder', 'x'))
start, end = image.exact_fde(0x37c4430)
if not ((start, end) == (0x37c4430, 0x37c4644)):
    raise AssertionError()
raw = image.blob[image.offset(start):image.offset(end)]
rows = list(decoder.disasm(raw, start))
if not (sum(i.size for i in rows) == len(raw)):
    raise AssertionError()
print('FDE', hex(start), hex(end))
for i in rows:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


class TreeCaller(ring['Caller']):
    def __init__(self, patches=None):
        super().__init__(patches)
        self.real.add(start)

    def block(self, pc, stop):
        # The longest three-level fixture exceeds the ring probe's 5000 steps.
        for _ in range(20000):
            if pc == stop:
                return
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code, pc)
            pc = self.step(self.cache[pc])
        raise AssertionError('tree step limit')

    def project(self, arena):
        sp = x.STACK_TOP - 0x400
        self.memory.reset(len(arena))
        self.regs = [x.POISON] * 16
        self.regs[x.RSP], self.regs[x.RDX] = sp, x.HEAP_BASE
        self.memory.put_bytes(x.HEAP_BASE, arena)
        self.block(0x36c7cfe, 0x36c7d22)
        self.block(0x36c7d93, 0x36c7ee4)
        if not (self.regs[x.RSP] == sp and self.regs[x.RSI] == sp + 0xf8):
            raise AssertionError()
        return self.memory.bytes_at(sp + 0xf8, 48).hex()


def fixtures(height, width, overflow):
    arena = bytearray(256)
    count = 0

    def node(level, parent, edge):
        nonlocal count
        pos = len(arena)
        addr = x.HEAP_BASE + pos
        arena.extend(b'\xab' * 0x1a0)
        n = width if level == height else 5
        pack_into('<Q', arena, pos, parent)
        pack_into('<HH', arena, pos + 0x13c, edge, n)
        for i in range(n):
            count += 1
            value = 2**64 - 2 if overflow and count == 1 else count * 17
            pack_into('<Q', arena, pos + 8 + 8*i, value)
        if level:
            for i in range(n+1):
                child = node(level-1, addr, i)
                pack_into('<Q', arena, pos + 0x140 + 8*i, child)
        return addr

    root = node(height, 0, 0) if width else 0
    arena[32:72] = bytes(range(40))
    for remaining in range(count + 1):
        pack_into('<4Q', arena, 0, 1 << 63, root, height, remaining if root else 99)
        yield (height, width, overflow, remaining), bytes(arena)


cases = [case for h, widths in [(0, range(12)), (1, [1, 2, 5, 11]), (2, [1, 2])]
         for w in widths for overflow in (False, True) for case in fixtures(h, w, overflow)]
oracle = TreeCaller()
tree_count = len(cases)
for head, length, slots in ring['cases']:
    arena = bytearray(256)
    arena[:72] = pack('<4Q', len(slots), x.HEAP_BASE + 256, head, length) + bytes(range(40))
    for value in slots:
        arena.extend(b'\xab' * 24 + pack('<Q', value))
    cases.append(((head, length, slots), bytes(arena)))
expected = [oracle.project(data) for _, data in cases]
if not (expected[tree_count:] == ring['expected']):
    raise AssertionError()
with TemporaryDirectory() as tmp:
    lib, exe = tmp + '/libprojection.rlib', tmp + '/probe'
    check_output(['rustc', '--edition=2021', '-O', '--crate-name=node115_staking_projection',
                  '--crate-type=rlib', ring['source'], '-o', lib])
    check_output(['rustc', '--edition=2021', '-O', here/'probe.rs', '--extern',
                  'node115_staking_projection='+lib, '-o', exe])
    inputs = b''.join(pack('<I', len(data)) + data for _, data in cases)
    actual = check_output([exe], input=inputs).decode().splitlines()
wrong = [(key, a, b) for (key, _), a, b in zip(cases, expected, actual, strict=True) if a != b]
print('descriptor tree', tree_count, 'ring', len(cases)-tree_count, '48-byte mismatches', len(wrong), '/', len(cases), wrong[:2])
if not (not wrong):
    raise AssertionError()
for va, old, new in [(0x37c4601, 8, 16), (0x37c455d, 0x48, 0x40), (0x4351f2a, 0x42, 0x43)]:
    if not (image.blob[image.offset(va)] == old):
        raise AssertionError()
    mutant = TreeCaller({va: new})
    for (key, data), exp in zip(cases, expected):
        got = mutant.project(data)
        if got != exp:
            print('detected', hex(va), hex(old), '->', hex(new), key, exp, got)
            break
    else:
        raise AssertionError(hex(va))
