# SPDX-License-Identifier: MIT
"""Compare #115 map reads through the budget with Rust fold_extended."""
import hashlib
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'budget-row-readback'))
import readback as b

x, user, check, M = b.x, b.user, b.check, b.MAX
starts = (0x2a8b0a0, 0x4716be0, 0x4716cc0)
# Key selector 20 = hit, 21 = empty, otherwise flip that byte.
spot = (20, 19, 73, 0)
perp = (20, 79, 43, 3)
empty = (21, 0, 0, 0)
cases = [(empty,), (spot,), (empty, perp), (spot, perp, empty),
         (spot, (20, 19, M, 7), perp), ((20, M, M, 0), perp),
         (empty, (20, M, M, M), (20, 1, 1, 1)),
         (empty, (20, M-1, 0, 2)), (spot, (20, M-19, M-73, 0))]
for j in range(20):
    cases.extend([((j, *spot[1:]), perp), (spot, (j, *perp[1:]))])


def install(m, rows):
    mem = m.memory
    for a in [0x64fda80+80, 0x64fda80+88, 0x64fd958+64, 0x64fd958+72, 0x64fd9a8]:
        mem.statics[a] = 0
    for i, (k, scaled, raw, extra) in enumerate(rows):
        table = b.dex+(i-1)*0x510+96 if i else b.exchange+0x3f0
        ptr = b.dex + 0x4000 + i*256
        mem.write(table+8, 8, ptr)
        mem.write(table+16, 8, int(k != 21))
        if k == 21:
            continue
        key = bytearray(user)
        if k < 20:
            key[k] ^= 1
        mem.put_bytes(ptr+(128 if i else 88), key)
        mem.put_bytes(ptr+(80 if i else 64), struct.pack('<3Q', scaled, raw, extra))
    del m.calls[starts[0]], m.calls[starts[1]]
    m.real.update(starts)


def run(rows, patches=None):
    m = x.Machine(b.image, patches)
    events = b.configure(m, None, rows[1:], 142, 100)
    install(m, rows)
    out = x.HEAP_BASE
    m.memory.put_bytes(out+128, user)
    step, pair, visits = m.step, [], []

    def trace(ins):
        if ins.next == 0x2b919e7:
            pair.extend([m.regs[x.RAX], m.regs[x.RDX]])
        if ins.next in (0x4716be2, 0x4716cc2):
            visits.append(m.regs[x.RDI]-b.exchange)
        return step(ins)

    m.step = trace
    ret = m.run(0x2b91990, {x.RDI: out, x.RSI: b.exchange, x.RDX: out+128})
    offsets = [b.dex-b.exchange+i*0x510+96 for i in range(len(rows)-1)]
    check(ret == out and visits == offsets+[0x3f0]+offsets, "map order")
    return pair, m.memory.bytes_at(out, 44), events, m.seen


probe = r'''
use volume_fold::*;
use std::collections::HashMap;
fn main() {
    let user = std::array::from_fn(|i| i as u8);
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut spot = HashMap::new();
        let mut perps = Vec::new();
        let mut extra = 0u64;
        let fields: Vec<u64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        for (i, f) in fields.chunks_exact(4).enumerate() {
            let mut key = user;
            if f[0] < 20 { key[f[0] as usize] ^= 1; }
            if i == 0 {
                let mut row = SpotVolume::default();
                (row.scaled, row.raw) = (f[1], f[2]);
                if f[0] != 21 { spot.insert(key, row); }
            } else {
                let mut users = HashMap::new();
                let mut row = PerpVolume::default();
                (row.scaled, row.raw) = (f[1], f[2]);
                if f[0] != 21 { users.insert(PerpKey(key), row); }
                if users.contains_key(&PerpKey(user)) { extra = extra.saturating_add(f[3]); }
                perps.push(PerpVenue::new(users));
            }
        }
        let (a,b) = fold_extended(&VolumeMaps::new(spot, perps), &user);
        println!("{a} {b} {}", a.saturating_add(extra));
    }
}
'''


def rust(fixtures):
    src = b.ROOT / 'src/node115-fees/src/volume_fold.rs'
    print("volume_fold.rs", hashlib.sha256(src.read_bytes()).hexdigest())
    print(sp.check_output(['rustc', '-V'], text=True).strip())
    data = ''.join(' '.join(str(v) for row in rows for v in row)+'\n' for rows in fixtures)
    with tempfile.TemporaryDirectory() as t:
        exe = Path(t)/'fold'
        sp.run(['rustc', '--edition=2021', '-O', '-C', 'overflow-checks=on',
                '-Awarnings', '-', '-o', exe], text=True, check=True,
               input=f'#[path="{src}"] mod volume_fold;\n'+probe)
        result = sp.run([exe], input=data, text=True, check=True, capture_output=True)
        print("Rust overflow diagnostics", result.stderr.count("volume overflow"))
        return [list(map(int, s.split())) for s in result.stdout.splitlines()]


def verify(rows, expected, patches=None):
    pair, buf, events, seen = run(rows, patches)
    total = expected[2]
    check(pair == expected[:2], "pair")
    check(buf == struct.pack('<4QiII', total, 42, 10000+total//100, 0, 1, 2, 3), "budget")
    carries = {4: 2, 5: 3, 6: 4, 7: 1}.get(cases.index(rows), 0)
    check(events == ["overflow"]*carries, "carry")
    print("PASS", rows, pair, buf.hex(), events)
    return seen


if __name__ == '__main__':
    results = rust(cases)
    all_seen = set()
    for rows, expected in zip(cases, results, strict=True):
        all_seen.update(verify(rows, expected))
    b.dump([*starts, 0x2b91990, 0x2a8a600], all_seen)
    for va, old, new, why in [(0x4716c1f, 144, 128, 'pair'), (0x4716cfc, 104, 88, 'pair'),
                              (0x2a8b11f, 80, 88, 'pair'), (0x2a8b123, 88, 96, 'pair'),
                              (0x2a8b224, 64, 72, 'pair'), (0x2a8b228, 72, 64, 'pair'),
                              (0x2b91a59, 96, 88, 'budget')]:
        check(b.image.blob[b.image.offset(va)] == old, "original byte")
        try:
            verify(cases[3], results[3], {va: new})
        except ValueError as err:
            check(str(err) == why, "control reason")
            print("REJECT %x %02x -> %02x" % (va, old, new), why)
        else:
            raise ValueError("undetected mutation")
