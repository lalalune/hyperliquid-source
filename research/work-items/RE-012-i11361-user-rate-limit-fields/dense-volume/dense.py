# SPDX-License-Identifier: MIT
"""RE-012 #11361 multi-user volume readback, static #115."""
import hashlib
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'volume-rows'))
import rows as r

b, x, check = r.b, r.x, r.check
helpers = (0x4717440, 0x45927a0, 0x3ee6740, 0x3ee69c0)
probe = r'''
use volume_fold::*;
use std::collections::HashMap;
use std::hash::{DefaultHasher,Hasher};
fn key(n:u8) -> [u8;20] {
    let mut k = std::array::from_fn(|i| i as u8);
    k[19] = n;
    k
}
fn main() {
    let mut spot = HashMap::new();
    let mut perp = HashMap::new();
    let mut extra = HashMap::new();
    for n in 0..56u8 {
        let mut s = SpotVolume::default();
        s.scaled = 101 + n as u64;
        s.raw = 2000 + n as u64;
        spot.insert(key(n),s);
        let mut p = PerpVolume::default();
        p.scaled = 1000 + 10*n as u64;
        p.raw = 500 + n as u64;
        perp.insert(PerpKey(key(n+16)),p);
        extra.insert(key(n+16),31 + n as u64);
    }
    let maps = VolumeMaps::new(spot,vec![PerpVenue::new(perp)]);
    for n in 0..96 {
        let k = key(n);
        let mut h = DefaultHasher::new();
        h.write(&k);
        let (a,b) = fold_extended(&maps,&k);
        println!("{} {a} {b} {}",h.finish(),a+extra.get(&k).copied().unwrap_or(0));
    }
}
'''


def rust():
    src = b.ROOT / 'src/node115-fees/src/volume_fold.rs'
    print('volume_fold.rs', hashlib.sha256(src.read_bytes()).hexdigest())
    print(sp.check_output(['rustc', '-V'], text=True).strip())
    with tempfile.TemporaryDirectory() as t:
        exe = Path(t)/'fold'
        sp.run(['rustc', '--edition=2021', '-O', '-C', 'overflow-checks=on',
                '-Awarnings', '-', '-o', exe], text=True, check=True,
               input=f'#[path="{src}"] mod volume_fold;\n'+probe)
        lines = sp.check_output([exe], text=True).splitlines()
    check(len(lines) == 96, 'count')
    return [tuple(map(int, line.split())) for line in lines]


def key(n):
    return bytes(range(19)) + bytes([n])


def table(mem, addr, ptr, ids, oracle, stride, keyoff):
    ctrl = ptr+0x3000
    mem.put_bytes(addr, struct.pack('<9Q', len(ids), ptr, len(ids), ctrl,
                                    63, 56-len(ids), len(ids), 0, 0))
    tags = bytearray([255]*64)
    for i, n in enumerate(ids):
        h = oracle[n][0]
        pos = h & 63
        for step in range(1, 5):
            free = next(((pos+j)&63 for j in range(16) if tags[(pos+j)&63] == 255), None)
            if free is not None:
                break
            pos = (pos+step*16)&63
        check(free is not None, 'slot')
        tags[free] = h >> 57
        mem.write(ctrl-8*(free+1), 8, i)
        row = ptr+stride*i
        mem.write(row, 8, h)
        mem.put_bytes(row+keyoff, key(n))
        yield row, n
    mem.put_bytes(ctrl, tags+tags[:16])


def install(m, oracle):
    r.install(m, (r.empty, r.empty))
    m.real.update(helpers)
    for j, (addr, stride, off) in enumerate([(b.exchange+0x3f0,112,88), (b.dex+96,152,128)]):
        ids = range(71, 15, -1) if j else range(56)
        for row, n in table(m.memory, addr, b.dex+0x10000*(j+1), ids, oracle, stride, off):
            if j:
                i = n-16
                m.memory.put_bytes(row+80, struct.pack('<3Q',1000+10*i,500+i,31+i))
            else:
                m.memory.put_bytes(row+64, struct.pack('<2Q',101+n,2000+n))


def compare(n, oracle, patches=None):
    h, a, raw, total = oracle[n]
    m = x.Machine(b.image, patches)
    events = b.configure(m, None, [0], 142, 100, key(n))
    install(m, oracle)
    out = x.HEAP_BASE
    m.memory.put_bytes(out+128, key(n))
    step, hashes, pair, path = m.step, [], [], []

    selected = []

    def trace(ins):
        path.append(ins.next)
        if ins.next in (0x4716c5b, 0x4716d35):
            hashes.append(m.regs[x.RAX])
        if ins.next == 0x2b919e7:
            pair.extend([m.regs[x.RAX], m.regs[x.RDX]])
        pc = step(ins)
        if pc in (0x2a8b101, 0x2a8b209, 0x2b91a3b):
            selected.append(m.regs[x.RAX])
        return pc

    m.step = trace
    ret = m.run(0x2b91990, {x.RDI: out, x.RSI: b.exchange, x.RDX: out+128})
    check(ret == out and not events, 'return')
    check(hashes == [h]*3, f'hash {h:x} {hashes}')
    check(pair == [a, raw], 'fold')
    buf = m.memory.bytes_at(out, 44)
    check(buf == struct.pack('<4QiII', total,42,10000+total//100,0,1,2,3), 'budget')
    perp = b.dex+0x20000+152*(71-n) if 16 <= n < 72 else 0
    spot = b.dex+0x10000+112*n if n < 56 else 0
    check(selected == [perp, spot, perp], 'selected pointers')
    print('PASS', n, hex(h), pair, buf.hex(), path.count(0x3ee6826), path.count(0x3ee6a96), selected)
    return m.seen


if __name__ == '__main__':
    oracle = rust()
    seen = set()
    for n in range(96):
        seen.update(compare(n, oracle))
    b.dump([*helpers, *r.starts, 0x2b91990, 0x2a8a600], seen)
    for va, old, new in [(0x3ee67ef,144,128), (0x3ee6a69,104,88),
                         (0x4716c8c,152,144), (0x4716d66,112,104)]:
        check(b.image.blob[b.image.offset(va)] == old, f'byte {va:x}')
        try:
            compare(32, oracle, {va:new})
        except ValueError as err:
            check(str(err) == 'fold', 'control reason')
            print('REJECT %x %02x -> %02x' % (va, old, new), err)
        else:
            raise ValueError('missed corruption')
