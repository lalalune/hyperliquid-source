"""RE-002 #11389. Place rebuilt sections before reading either measured FDE."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
prior = HERE.parents[1] / 'RE-001-node115-p05-float88-sorts'
helpers = runpy.run_path(str(HERE.parent/'sort-scratch-88/check.py'))
extract, sha, md = (helpers[k] for k in ('extract', 'sha', 'md'))
node = Path('artifacts/node/115/hl-node')
pivot, drift, quick = 0x2ed0380, 0x2ed2e40, 0x2ef1b80


def build(path, pattern):
    for f in sorted(path.glob('*.o')):
        for name, pair in extract(f, pattern).items():
            yield f, name, pair


def rebuilt(va):
    row, = [r for r in json.loads((prior/'census.json').read_bytes())['records']
            if r['start'] == va]
    for units in (5, 8):
        folder = Path('work/i11389/float-replay') / f'u{units}-none'
        (f, name, (code, rel)), = [
            item for item in build(folder, '12sort_float88')
            if sha(item[2][0]) == row['source_body_sha256']]
        print(units, sha(f.read_bytes()), name, sha(code))
        if units == 5:
            first = code, rel
        else:
            assert first == (code, rel)
    return first


def independent(ascending):
    with tempfile.TemporaryDirectory() as tmp:
        src = (HERE/'key.rs').read_text()
        if ascending:
            src = src.replace('key(y).cmp(&key(x))', 'key(x).cmp(&key(y))')
        Path(tmp, 'key.rs').write_text(src)
        args = ['rustc', '+1.95.0', '--crate-type=lib', '--emit=obj', '-O',
                '-Coverflow-checks=yes', '-Ccodegen-units=16',
                '-Cllvm-args=-inline-threshold=225', 'key.rs']
        subprocess.run(args, cwd=tmp, check=True)
        (_, _, pair), = build(Path(tmp), 'median3_rec')
        print(' '.join(args), sha(src.encode()), sha(pair[0]))
        return pair


def place(va, pair, bindings):
    code, rel = pair
    out = bytearray(code)
    assert len(bindings) == len(rel)
    for r, (fragment, kind, dest) in zip(rel, bindings):
        off = r['offset']
        assert fragment in r['symbol']
        assert (r['kind'], r['width'], r['addend']) == (kind, 4, -4)
        assert out[off:off+4] == bytes(4)
        struct.pack_into('<i', out, off, dest + r['addend'] - (va + off))
        print(r, hex(dest))
    return bytes(out)


def measure(body, va, pair, out):
    t = body(va, len(out))
    raw = pair[0]
    print('raw', raw.hex())
    print('placed', out.hex())
    print('target', t.hex())
    print('equal before', sum(a == b for a,b in zip(t,raw)), 'after', len(out))
    assert out == t
    instructions = list(md.disasm(t, va))
    assert sum(i.size for i in instructions) == len(t)
    for r in pair[1]:
        off = va + r['offset']
        ins, = [i for i in instructions if i.address <= off < i.address+i.size]
        assert ins.address + ins.size == off+4
        print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
        assert out[:r['offset']] + bytes(4) + out[r['offset']+4:] != t
    bad = bytearray(out)
    for i in range(len(t)):
        bad[i] ^= 1
        assert bad != t
        bad[i] ^= 1
    print('rejected omissions', len(pair[1]), 'byte mutations', len(t))


def dynamic():
    return subprocess.check_output(['readelf', '-Wr', node], text=True).splitlines()


def unique(lines, typ, last):
    line, = [s for s in lines if typ in s and s.split()[-1] == last]
    print(line)
    return int(line.split()[0], 16)


if __name__ == '__main__':
    body = helpers['inputs']()
    lines = dynamic()
    slot = unique(lines, 'R_X86_64_RELATIVE', f'{quick:x}')
    memcpy, = [int(s.split()[0],16) for s in lines
               if 'R_X86_64_GLOB_DAT' in s and ' memcpy@' in s]
    data = node.read_bytes()[:0x1418254]
    mask = struct.pack('<QQ', 1 << 63, 1 << 63)
    sign, = [i for i in range(0,len(data),16) if data[i:i+16] == mask]
    print('aligned sign pair', hex(sign), mask.hex())
    p, d = rebuilt(pivot), rebuilt(drift)
    self_calls = [('median3_rec',4,pivot)]*3
    q = ('9quicksort9quicksort',9,slot)
    m = ('memcpy',9,memcpy)
    c = ('.LCPI',2,sign)
    a = place(pivot, p, self_calls)
    b = place(drift, d, [q,c,c,m,q,q,m,q])
    assert place(pivot, independent(False), self_calls) == a
    neg = place(pivot, independent(True), self_calls)
    assert len(neg) == len(a) and neg != a
    print('ascending differs', [i for i in range(len(a)) if a[i]!=neg[i]])
    measure(body,pivot,p,a)
    measure(body,drift,d,b)
    parent = body(0x2eeeee0,286)
    assert any(i.address == 0x2eeef91 and i.op_str == hex(drift)
               for i in md.disasm(parent,0x2eeeee0) if i.mnemonic == 'call')
    child = body(quick,1897)
    assert any(i.address == 0x2ef1c7e and i.op_str == hex(pivot)
               for i in md.disasm(child,quick) if i.mnemonic == 'call')
