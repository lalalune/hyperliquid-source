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
from struct import pack_into, unpack_from
epoch = Path('src/node115-validator-epoch-ring/src/lib.rs')
print(epoch, sha256(epoch.read_bytes()).hexdigest())
for entry, end in [(0x36c7b30, 0x36c7f6d), (0x4551810, 0x455192b)]:
    if not (image.exact_fde(entry) == (entry, end)):
        raise AssertionError()
    print('FDE', hex(entry), hex(end))
    raw = image.blob[image.offset(entry):image.offset(end)]
    rows = list(decoder.disasm(raw, entry))
    if not (sum(i.size for i in rows) == len(raw)):
        raise AssertionError()
    for i in rows:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


class Lookup(x.Machine):
    def __init__(self, patches=None):
        super().__init__(image, patches)
        self.real = {0x4551810, 0x37c5530, 0x4351de0, 0x37c4430}

    def run(self, arena, query):
        sp = x.STACK_TOP - 0x108
        out = sp + 0x40
        self.memory.reset(len(arena))
        self.memory.put_bytes(x.HEAP_BASE, arena)
        self.memory.put_bytes(sp, bytes(8))
        self.regs = [x.POISON] * 16
        self.regs[x.RSP], self.regs[x.RDI] = sp, out
        self.regs[x.RSI], self.regs[x.RDX] = x.HEAP_BASE, query
        pc, records, offset = 0x36c7b30, [], None
        for _ in range(20000):
            if pc == 0:
                if not (self.regs[x.RAX] == out and self.regs[x.RSP] == sp+8):
                    raise AssertionError()
                data = self.memory.bytes_at(out, 40)
                status = unpack_from('<H', data)[0]
                if status == 155:
                    if not (offset is None and not records):
                        raise AssertionError()
                    return f'{status} {unpack_from("<Q", data, 8)[0]}'
                if not (offset is not None):
                    raise AssertionError()
                return ' '.join([str(status), str(unpack_from('<Q', data, 32)[0]), str(offset), *records])
            if pc == 0x36c7c2a:
                offset = self.regs[x.RAX] - x.HEAP_BASE
                cap = unpack_from('<Q', arena)[0]
                if cap != 1 << 63 and offset >= 64+56*cap:
                    return f'outside {offset}'
            if pc == 0x36c7ee4:
                records.append(self.memory.bytes_at(self.regs[x.RSI], 48).hex())
                self.regs[x.RAX], pc = 0, 0x36c7ee9
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code, pc)
            pc = self.step(self.cache[pc])
        raise AssertionError('step limit')


base, tag, maximum = x.HEAP_BASE, 1 << 63, 2**64-1


def members(buf, pos, number):
    if number % 5 == 0:
        return
    count = 1 + number % 2
    ptr = base + len(buf)
    if number % 3:
        pack_into('<4Q', buf, pos, 2, ptr, 1, count)
        buf.extend(bytes(208))
        offsets = [ptr-base+136, ptr-base+32]
    else:
        pack_into('<4Q', buf, pos, tag, ptr, 0, count)
        buf.extend(bytes(0x488))
        pack_into('<H', buf, ptr-base+0x482, count)
        offsets = [ptr-base+0x168, ptr-base+0x1b0]
    for i, off in enumerate(offsets[:count]):
        pack_into('<4Q', buf, off, 1, base+len(buf), 0, 1)
        buf[off+32:off+72] = bytes([number, i])*20
        buf.extend(bytes(24)+pack('<Q', number*100+i))


def ring(cap, head, keys):
    buf = bytearray(64 + cap*56)
    pack_into('<4Q', buf, 0, cap, base+64, head, len(keys))
    for i, key in enumerate(keys):
        pos = 64 + (head+i) % cap*56
        pack_into('<Q', buf, pos, key)
        members(buf, pos+8, i+1)
    return bytes(buf)


def tree(height, width):
    buf = bytearray(64)
    keys = []

    def node(level):
        pos = len(buf)
        buf.extend(bytes(0x2d8))
        n = width if level == height else 5
        pack_into('<H', buf, pos+0x272, n)
        for i in range(n+1):
            if level:
                child = node(level-1)
                pack_into('<Q', buf, pos+0x278+i*8, child)
            if i < n:
                key = tag-9 + 2*len(keys)
                keys.append(key)
                pack_into('<Q', buf, pos+0x218+8*i, key)
                members(buf, pos+48*i, len(keys))
        return base+pos
    root = node(height) if width else 0
    pack_into('<4Q', buf, 0, tag, root, height, len(keys))
    return bytes(buf), keys


cases = []
for keys in [[], [0], [0, 1, tag, maximum], [1, 1, 1, 1, 2], [2, 2**32+2, tag-1, tag, tag+1, maximum]]:
    for cap in range(len(keys), len(keys)+3):
        for head in range(max(1, 2*cap)):
            data = ring(cap, head, keys)
            for k in [0, 1, 2, 3, 2**32+2, tag-1, tag, tag+1, maximum-1, maximum]:
                cases.append((data, k))
ring_count = len(cases)
for h, w in [(0, 0), (0, 11), (1, 3), (2, 2)]:
    data, keys = tree(h, w)
    for k in [0, maximum, *(v+d for v in keys for d in (0, 1))]:
        cases.append((data, k))
oracle = Lookup()
expected = [oracle.run(*c) for c in cases]
excluded = [(i, s) for i, s in enumerate(expected) if s.startswith('outside')]
print('outside ring, stopped before descriptor read', len(excluded), excluded[:3])
if not ((259, 'outside 352') in excluded):
    raise AssertionError()
expected = ['bounds' if s.startswith('outside') else s for s in expected]
with TemporaryDirectory() as tmp:
    args = []
    for name, path, edition in [('node115_validator_epoch_ring', epoch, '2024'),
                                ('node115_staking_projection', source, '2021')]:
        lib = tmp+'/lib'+name+'.rlib'
        check_output(['rustc', '--edition='+edition, '-O', '--crate-name='+name,
                      '--crate-type=rlib', path, '-o', lib])
        args += ['--extern', name+'='+lib]
    exe = tmp+'/probe'
    check_output(['rustc', '--edition=2024', '-O', here/'probe.rs', *args, '-o', exe])
    inputs = b''.join(pack('<IQ', len(data), k)+data for data, k in cases)
    actual = check_output([exe], input=inputs).decode().splitlines()
wrong = [(i, a, b) for i, (a, b) in enumerate(zip(expected, actual, strict=True)) if a != b]
print('ring', ring_count, 'tree', len(cases)-ring_count, 'miss', expected.count('155 0'),
      'empty hit', sum(len(s.split()) == 3 for s in expected),
      'records', sum(max(0, len(s.split())-3) for s in expected),
      'stream sha256', sha256('\n'.join(expected).encode()).hexdigest())
print('mismatches', len(wrong), '/', len(cases), wrong[:1])
if not (not wrong):
    raise AssertionError()
for va, old, new, indices in [(0x36c7ba2, 0x97, 0x93, range(ring_count, len(cases))),
                              (0x45518f6, 0x47, 0x43, range(ring_count)),
                              (0x36c7f1e, 0xa2, 0xa3, range(ring_count))]:
    if not (image.blob[image.offset(va)] == old):
        raise AssertionError()
    mutant = Lookup({va: new})
    for i in indices:
        if expected[i] == 'bounds':
            continue
        got = mutant.run(*cases[i])
        if got != actual[i]:
            print('detected', hex(va), hex(old), '->', hex(new), 'case', i, actual[i], 'mutant', got)
            break
    else:
        raise AssertionError(hex(va))
