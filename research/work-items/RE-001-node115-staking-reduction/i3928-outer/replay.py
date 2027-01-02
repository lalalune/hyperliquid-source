"""Offline differential check from repository root. Only new Rust runs natively."""
from hashlib import sha256
from pathlib import Path
from platform import machine, system, python_version
from struct import pack
from subprocess import check_output
import sys
from tempfile import TemporaryDirectory

import capstone
sys.path.insert(0, 'tools')
import staking_validator_snapshot115 as x

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = x.load_image(expected=digest)
here = Path(__file__).parent
source = Path('src/node115-staking-projection/src/lib.rs')
print('RE-008 #3928', digest, system(), machine(), python_version(), capstone.__version__,
      check_output(['rustc', '-V'], text=True).strip())
print('source', sha256(source.read_bytes()).hexdigest())
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
from struct import pack_into
for entry, start, end in [(0x36c7b30, 0x36c7c2a, 0x36c7d93),
                          (0x36c7b30, 0x36c7ede, 0x36c7efa),
                          (0x37c5530, 0x37c5530, 0x37c5759)]:
    bounds = image.exact_fde(entry)
    print('FDE', *map(hex, bounds))
    if not (bounds[0] <= start < end <= bounds[1] and (entry != start or bounds[1] == end)):
        raise AssertionError()
    raw = image.blob[image.offset(start):image.offset(end)]
    rows = list(decoder.disasm(raw, start))
    if not (sum(i.size for i in rows) == len(raw)):
        raise AssertionError()
    for i in rows:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


class Outer(x.Machine):
    def __init__(self, patches=None):
        super().__init__(image, patches)
        self.real = {0x37c5530, 0x4351de0, 0x37c4430}

    def run(self, data):
        sp = x.STACK_TOP - 0x400
        self.memory.reset(len(data))
        self.memory.put_bytes(x.HEAP_BASE, data)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP], self.regs[x.RAX] = sp, x.HEAP_BASE
        pc, records = 0x36c7c2a, []
        for _ in range(100000):
            if pc == 0x36c7efa:
                if not (self.regs[x.RSP] == sp):
                    raise AssertionError()
                return ''.join(records)
            if pc == 0x36c7ee4:
                if not (self.regs[x.RSI] == sp + 0xf8 and self.regs[x.RDI] == sp + 0x58):
                    raise AssertionError()
                records.append(self.memory.bytes_at(sp + 0xf8, 48).hex())
                self.regs[x.RAX], pc = 0, 0x36c7ee9
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code, pc)
            pc = self.step(self.cache[pc])
        raise AssertionError('step limit')


def fixture(height, width, head, count):
    buf = bytearray(256)
    base = x.HEAP_BASE
    seq = 0

    def member(off):
        nonlocal seq
        seq += 1
        ptr = base + len(buf)
        if seq % 2:
            header = (3, ptr, 2, 2)
            for n in (seq, 999, seq*10):
                buf.extend(bytes(24) + pack('<Q', n))
        else:
            header = (1 << 63, ptr, 0, 2)
            buf.extend(pack('<3Q', 0, seq, seq*100) + bytes(0x13e-24) + pack('<H', 2))
        buf[off:off+72] = pack('<4Q', *header) + bytes(range(seq, seq+40))

    def node(level, parent, edge):
        off = len(buf)
        buf.extend(bytes(0x4e8))
        size = width if level == height else 5
        pack_into('<Q', buf, off+0x160, parent)
        pack_into('<HH', buf, off+0x480, edge, size)
        for i in range(size):
            member(off+0x168+72*i)
        if level:
            for i in range(size+1):
                child = node(level-1, base+off, i)
                pack_into('<Q', buf, off+0x488+8*i, child)
        return base+off

    if height < 0:
        buf.extend(bytes(104*width))
        for i in range(width):
            member(256+104*i+32)
        header = (width, base+256, head, count)
    else:
        root = node(height, 0, 0) if width else 0
        header = (1 << 63, root, height, seq if count is None else count)
    pack_into('<4Q', buf, 0, *header)
    return bytes(buf)


keys = [(-1, w, h, n) for w in range(9) for h in range(max(1, 2*w)) for n in range(w+1)]
keys += [(0, 0, 0, 99)] + [(h, w, 0, n) for h in range(3)
                            for w in range(1, 12 if h < 2 else 4) for n in (0, 1, 6 if h else w, None)]
cases = [fixture(*k) for k in keys]
oracle = Outer()
expected = [oracle.run(data) for data in cases]
with TemporaryDirectory() as tmp:
    lib, exe = tmp + '/libprojection.rlib', tmp + '/probe'
    check_output(['rustc', '--edition=2021', '-O', '--crate-name=node115_staking_projection',
                  '--crate-type=rlib', source, '-o', lib])
    check_output(['rustc', '--edition=2021', '-O', here/'probe.rs', '--extern',
                  'node115_staking_projection='+lib, '-o', exe])
    inputs = b''.join(pack('<I', len(data)) + data for data in cases)
    actual = check_output([exe], input=inputs).decode().splitlines()
wrong = [k for k, a, b in zip(keys, expected, actual, strict=True) if a != b]
print('sequences', len(keys), 'records', sum(map(len, expected))//96,
      'mismatches', len(wrong), wrong[:2], 'stream sha256', sha256('\n'.join(expected).encode()).hexdigest())
if not (not wrong):
    raise AssertionError()
for va, old, new, key in [(0x37c5662, 0x90, 0x88, (1, 1, 0, None)),
                          (0x36c7d95, 0x30, 0x34, (-1, 4, 3, 4))]:
    if not (image.blob[image.offset(va)] == old):
        raise AssertionError()
    ix = keys.index(key)
    bad = Outer({va: new}).run(cases[ix])
    if not (bad != actual[ix]):
        raise AssertionError()
    first = next(i for i, (a, b) in enumerate(zip(bytes.fromhex(bad), bytes.fromhex(actual[ix]))) if a != b)
    print('detected', hex(va), hex(old), '->', hex(new), key, 'first differing byte', first)
