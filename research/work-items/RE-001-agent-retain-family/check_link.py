import tempfile
from pathlib import Path
import sys, subprocess as sp, struct
d = Path('research/work-items/RE-010-node115-agent-link-collect').resolve()
sys.path.insert(0, str(d))
import verify as v
archive = (d / 'body.bin').read_bytes()
n = v.Elf((v.ROOT / 'artifacts/node/115/hl-node').read_bytes(), False)
if not (v.digest((v.ROOT / 'artifacts/node/115/hl-node').read_bytes()) == v.SHA):
    raise AssertionError()
with tempfile.TemporaryDirectory(dir='work') as tmp:
    for key in ('one', 'two'):
        out = Path(tmp) / key
        sp.run(v.CARGO + ['-j5'] + ['--manifest-path', str(d / 'probe/Cargo.toml'), '--target-dir', str(out)] + v.LINK, capture_output=True, check=True)
        e = v.Elf((out / 'release' / v.PROBE).read_bytes(), True)
        a, = [a for a, z in e.size.items() if z == 631 and any(('retain_mut' in name for name in e.names[a]))]
        b = e.body(a)
        t = n.body(0x3d973d0)
        r = e.rows(a)
        if not (v.compare(b, t, r)['relocation_qualified']):
            raise AssertionError()
        if not (v.compare(b, archive, r)['relocation_qualified']):
            raise AssertionError()
        print(key, hex(a), v.digest(e.table('.text')))
        if key == 'one':
            text = e.table('.text')
        else:
            if not (text == e.table('.text')):
                raise AssertionError()
        print(key, v.digest(b), v.compare(b, archive, r), flush=True)
        for row in r:
            o = row['offset']
            f = lambda body, base: base + o + 4 + struct.unpack_from('<i', body, o)[0]
            print(o, hex(f(t, 0x3d973d0)), hex(f(b, a)), v.check(n, f(t, 0x3d973d0), e, f(b, a), o))
