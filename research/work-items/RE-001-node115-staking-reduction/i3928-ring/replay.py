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
for entry, start, end in [(0x36c7b30, 0x36c7cfe, 0x36c7d22),
                          (0x36c7b30, 0x36c7d93, 0x36c7ee9),
                          (0x4351de0, 0x4351de0, 0x4351f56)]:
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


class Caller(x.Machine):
    def __init__(self, patches=None):
        super().__init__(image, patches)
        self.real = {0x4351de0}

    def block(self, pc, stop):
        for _ in range(5000):
            if pc == stop:
                return
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code, pc)
            pc = self.step(self.cache[pc])
        raise AssertionError('step limit')

    def record(self, head, length, slots):
        sp, obj, data = x.STACK_TOP - 0x400, x.HEAP_BASE, x.HEAP_BASE + 256
        self.memory.reset(1024)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP], self.regs[x.RDX] = sp, obj
        self.memory.put_bytes(obj, pack('<4Q', len(slots), data, head, length) + bytes(range(40)))
        self.memory.put_bytes(data, b''.join(b'\xab'*24 + pack('<Q', v) for v in slots))
        self.block(0x36c7cfe, 0x36c7d22)
        self.block(0x36c7d93, 0x36c7ee4)
        if not (self.regs[x.RSP] == sp and self.regs[x.RSI] == sp + 0xf8):
            raise AssertionError()
        return self.memory.bytes_at(self.regs[x.RSI], 48).hex()


def compare(cases):
    inputs = ''.join(' '.join(map(str, [h, n, *slots])) + '\n' for h, n, slots in cases)
    oracle = Caller()
    expected = [oracle.record(*case) for case in cases]
    with TemporaryDirectory() as tmp:
        lib, exe = tmp + '/libprojection.rlib', tmp + '/probe'
        check_output(['rustc', '--edition=2021', '-O', '--crate-name=node115_staking_projection',
                      '--crate-type=rlib', source, '-o', lib])
        check_output(['rustc', '--edition=2021', '-O', here/'probe.rs', '--extern',
                      'node115_staking_projection='+lib, '-o', exe])
        actual = check_output([exe], input=inputs, text=True).splitlines()
    wrong = [(case, a, b) for case, a, b in zip(cases, expected, actual, strict=True) if a != b]
    print('48-byte mismatches', len(wrong), '/', len(cases), wrong[:2])
    if not (not wrong):
        raise AssertionError()
    return expected


maximum = 2**64 - 1
cases = []
for cap in range(9):
    for length in range(cap+1):
        for head in (range(2*cap) if length else [maximum]):
            for values in (tuple(1 << i for i in range(cap)),
                           tuple([maximum-1] + [2]*cap)[:cap], (0,)*cap):
                cases.append((head, length, values))
expected = compare(cases)
for va, old, new in [(0x4351e43, 24, 16), (0x4351e49, 0x42, 0x43),
                     (0x36c7e4d, 5, 6), (0x36c7e17, 0x43, 0x47)]:
    if not (image.blob[image.offset(va)] == old):
        raise AssertionError()
    mutant = Caller({va: new})
    for case, exp in zip(cases, expected):
        got = mutant.record(*case)
        if exp != got:
            print('detected', hex(va), hex(old), '->', hex(new), case, exp, got)
            break
    else:
        if not (va == 0x36c7e17):
            raise AssertionError()
        print("undistinguished at output", hex(va), hex(old), "->", hex(new), len(cases))
