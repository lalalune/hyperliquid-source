"""Bind history cleanup landing pads to the actual #115 FDE augmentation."""
import runpy
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
prior = here.parent / 'demotion-deque'
probe = runpy.run_path(str(prior / 'compare.py'))
base = probe['base']
data, sha, run = base['data'], base['sha'], probe['run']
assert __debug__
outer, guard = probe['outer'], probe['guard']


def build():
    with tempfile.TemporaryDirectory(dir='work') as td:
        obj = Path(td) / 'layout.o'
        run('rustc', '--crate-type=lib', '--emit=obj', '-Copt-level=3',
            '-Clink-dead-code', prior / 'layout.rs', '-o', obj)
        result = {}
        for a, pattern in [(outer, '_ZN94_$LT$alloc..collections..vec_deque'),
                           (guard, 'Dropper$LT$layout..Row')]:
            sym, = [l.split()[-1] for l in run('nm', '-S', obj).splitlines() if pattern in l and int(l.split()[1],16)>1]
            result[a] = sections(obj, sym)
        return result


def sections(obj, sym):
    out = obj.parent / 'raw'
    def extract(prefix):
        section = prefix + sym
        run('objcopy', '--dump-section', section+'='+str(out), obj)
        raw = out.read_bytes()
        out.unlink()
        return raw
    return extract('.text.'), extract('.gcc_except_table.')


def resolve(a, offset):
    # #115 .eh_frame uses pcrel sdata4 for both PC and LSDA in this CIE.
    eh = 0xca6ed8
    f = eh + offset
    cie = f + 4 - int.from_bytes(data[f+4:f+8], 'little')
    assert cie == eh + 0x39672c
    assert data[cie+9:cie+14] == b'zPLR\0'
    assert bytes.fromhex('9b11244b051b1b') in data[cie:cie+32]
    def relative(p):
        return p + int.from_bytes(data[p:p+4], 'little', signed=True)
    assert relative(f+8) == a and data[f+16] == 4
    assert int.from_bytes(data[f+12:f+16], 'little') == len(base['body'](a))
    table = relative(f+17)
    assert 0x16c2c0 <= table < 0x4303f4
    print('FDE', hex(a), hex(base['frames'][a]), hex(f), data[f:f+21].hex(),
          'CIE', data[cie:cie+32].hex(), 'LSDA', hex(table))
    return table


def verify(a, offset, rust, expected):
    p = resolve(a, offset)
    assert not any(rust[3+rust[2]:])
    rust = rust[:3+rust[2]]
    raw = data[p:p+len(rust)]
    assert raw == rust and raw[:2] == b'\xff\x9b' and raw[3] == 1
    assert raw[2] < 128 and raw[4] < 128
    end = 3 + raw[2]
    assert end <= len(raw) and not any(raw[end:])
    print('object and target', raw.hex(), 'type base', end, 'sha256', sha(raw))
    cursor = 5
    def uleb():
        nonlocal cursor
        value = shift = 0
        while True:
            b = raw[cursor]
            cursor += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7
    ops = base['decode'](a, base['body'](a))
    edges = {}
    while cursor < 5 + raw[4]:
        start, size, pad, action = [uleb() for _ in range(4)]
        stop = start + size
        assert start in ops and (stop in ops or stop == len(base['body'](a)))
        assert not pad or pad in ops
        calls = [k for k,i in ops.items() if start <= k < stop and i.mnemonic == 'call']
        print('range', hex(start), hex(stop), 'pad', hex(pad), 'action', action,
              'calls', [hex(k) for k in calls])
        for k in calls:
            assert k not in edges
            edges[k] = pad, action
    assert cursor == 5 + raw[4] and raw[cursor:cursor+2] == b'\x7f\0'
    assert edges == expected, edges
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert bad != rust
    print('rejected', len(raw), 'single byte changes')


if __name__ == '__main__':
    print(sha(data), base['cs'].__version__, run('readelf','--version').splitlines()[0])
    print(run('rustc','-Vv').strip(), sha((prior/'layout.rs').read_bytes()))
    compiled = build()
    assert compiled == build()
    bodies = probe['build']((prior/'layout.rs').read_text())
    for a in [outer, guard]:
        assert compiled[a][0] == bodies[a][0]
        probe['compare'](a, base['body'](a), bodies)
        base['dump'](a)
    verify(outer, 0x6dc690, compiled[outer][1], {
        0x7d:(0xec,0), 0xad:(0xc6,0), 0xdc:(0xe6,1), 0xfd:(0x120,1),
        0x10d:(0x11a,1), 0x115:(0,0), 0x11a:(0,0), 0x120:(0,0)})
    verify(guard, 0x6d340c, compiled[guard][1], {
        0x2d:(0x43,0), 0x5c:(0x6e,1), 0x69:(0,0), 0x6e:(0,0)})
