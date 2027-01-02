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
from struct import pack_into, unpack_from
base = x.HEAP_BASE
for path in [source.with_name('profiles.rs'), Path(x.__file__)]:
    print(path.name, sha256(path.read_bytes()).hexdigest())


def dump(start, end, fde=True):
    if fde:
        if not (image.exact_fde(start) == (start, end)):
            raise AssertionError()
    raw = image.blob[image.offset(start):image.offset(end)]
    rows = list(capstone.Cs(3, 8).disasm(raw, start))
    if not (sum(i.size for i in rows) == len(raw)):
        raise AssertionError()
    for i in rows:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


def probe(data, path):
    with TemporaryDirectory() as tmp:
        lib = tmp+'/libprojection.rlib'
        rust = ['rustc', '--edition=2021', '-O']
        check_output(rust+['--crate-type=rlib', '--crate-name=node115_staking_projection', source, '-o', lib])
        check_output(rust+[path/'probe.rs', '--extern', 'node115_staking_projection='+lib, '-o', tmp+'/probe'])
        return check_output([tmp+'/probe'], input=data).decode().splitlines()


class Search(x.Machine):
    def setup(self, arena):
        sp = x.STACK_TOP-8
        self.memory.reset(len(arena))
        self.memory.statics[0x64dfb50] = 0x64dfb50
        self.memory.put_bytes(base, arena)
        self.memory.write(sp, 8, 0)
        self.regs = [x.POISON]*16
        self.regs[x.RSP], self.regs[x.RDI], self.regs[x.RSI] = sp, base, base+24

    def advance(self, pc):
        if pc not in self.cache:
            self.cache[pc] = x.decode(self.read_code, pc)
        ins = self.cache[pc]
        if ins.op == 'calli' and self.get(ins.a, 8) == 0x64dfb50:
            if not (self.regs[x.RDX] == 20):
                raise AssertionError()
            a, b = [self.memory.bytes_at(self.regs[r], 20) for r in (x.RDI, x.RSI)]
            self.regs[x.RAX] = next((u-v for u, v in zip(a, b) if u != v), 0) & 0xffffffff
            return ins.next
        return self.step(ins)

    def run(self, arena):
        self.setup(arena)
        pc, arg = 0x3901070, ''
        for _ in range(3000):
            if not pc:
                if not (self.regs[x.RSP] == x.STACK_TOP):
                    raise AssertionError()
                if not (self.memory.bytes_at(base, len(arena)) == arena):
                    raise AssertionError()
                return str(self.regs[x.RAX] & 255)+arg
            if pc == 0x39011d3:
                buf = self.memory.bytes_at(self.regs[x.RSI], 80)
                if not (buf[:56] == pack('<Q', base)+arena[24:72]):
                    raise AssertionError()
                leaf, height, idx = unpack_from('<QQQ', buf, 56)
                if not (height == 0):
                    raise AssertionError()
                arg = f' {leaf} {idx}' if leaf else ' empty'
                pc += 5
            else:
                pc = self.advance(pc)
        raise AssertionError('step limit')


def key(n):
    return pack('<Q', n)+bytes([128])*40


def fixtures():
    for count in range(12):
        for tree in [False, True]:
            buf = bytearray(8192)
            def node(pos, keys):
                pack_into('<H', buf, pos+0x21a, len(keys))
                buf[pos:pos+48*len(keys)] = b''.join(keys)
            keys = [key(4*i+3) for i in range(count)]
            node(128, keys)
            if tree:
                for i in range(count+1):
                    pos = 768+544*i
                    pack_into('<Q', buf, 128+0x220+8*i, base+pos)
                    node(pos, [key(4*i+1)])
            pack_into('<QQQ', buf, 0, base+128, int(tree), count+(count+1 if tree else 0))
            for n in [*range(4*count+4), 256, 2**63, 2**64-1]:
                buf[24:72] = key(n)
                yield bytes(buf)
    yield bytes(8192)
    for j in range(8, 48):
        for v in (0, 127, 128, 129, 255):
            buf = bytearray(8192)
            pack_into('<QQQ', buf, 0, base+128, 0, 1)
            node(128, [key(2**63)])
            buf[24:72] = key(2**63)
            buf[24+j] = v
            if v != 128 and j < 47:
                buf[25+j] = 255-v
            yield bytes(buf)


if __name__ == '__main__':
    dump(0x3901070, 0x39011f7)
    dump(0x36c7ee4, 0x36c7ef3, False)
    dump(0x36c7f35, 0x36c7f50, False)
    print(x.Memory(image).bytes_at(0x36c7f3c-0x2f2a40c, 52))
    print(next(l for l in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines() if l.startswith('00000000064dfb50')))
    cases = list(fixtures())
    rust = probe(b''.join(cases), here)
    m = Search(image)
    results = [m.run(a) for a in cases]
    if not (results == rust):
        raise AssertionError(next((i,u,v) for i,(u,v) in enumerate(zip(results,rust)) if u!=v))
    print('matches', len(results), 'duplicates', results.count('1'), 'empty', results.count('0 empty'),
          'result sha256', sha256('\n'.join(results).encode()).hexdigest())
    for va, value in [(0x390117e, 0), (0x39010ee, 0), (0x39010a9, 27)]:
        bad = Search(image, {va:value})
        for i, arena in enumerate(cases):
            changed = bad.run(arena)
            if changed != rust[i]:
                print('detected', hex(va), value, i, rust[i], 'vs', changed)
                break
        else:
            raise AssertionError(hex(va))
