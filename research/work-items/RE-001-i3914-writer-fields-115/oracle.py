"""RE-001 #3914. TT tracker writer with the actual serde_json pretty formatter."""
from copy import deepcopy
from hashlib import sha256
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE/'context.py'))
TT = runpy.run_path(str(HERE.parent/'RE-001-i3914-tracker-oracle-115/replay.py'))
R, uc, require = C['R'], C['uc'], C['require']
ROOT = 0x46b4230


def encode(cpu, i):
    x = TT['x']
    out, enc, data, state = (TT[k] for k in ('OUT', 'ENC', 'DATA', 'STATE'))
    m = cpu.memory
    m.reset(16384)
    cpu.seen.clear()
    TT['fixture'](m, i, True, False)
    before = m.bytes_at(state, data-state)
    m.put_bytes(out, struct.pack('<3Q', 8192, data, 0))
    m.put_bytes(enc, struct.pack('<4QB', out, out+64, 2, 0, 0))
    m.put_bytes(out+64, b'  ')
    cpu.run(ROOT, {x.RDI: state+8, x.RSI: enc})
    require(cpu.regs[x.RAX] == 0 and m.read(enc+24, 8) == 0, 'return and depth')
    n = m.read(out+16, 8)
    require(0 < n < 8192 and m.read(out+8, 8) == data and m.bytes_at(state, data-state) == before,
            'output bounds and input')
    return m.bytes_at(data, n)


def replay(raw):
    vectors = [bytes.fromhex(row) for row in raw.decode().splitlines()]
    require(len(vectors) == 144, 'tracker settings')
    cpu = TT['machine'](TT['x'].load_image(expected=uc.SHA256))
    hits = set()
    for i, expected in enumerate(vectors):
        require(encode(cpu, i) == expected, f'pretty JSON row {i}')
        hits.update(cpu.seen)
    require({ROOT, 0x4713ba0, 0x4207110, 0x466e880, 0x46708b0, 0x4651d20, 0x4719120, 0x46ef580} <= hits,
            'pretty path')
    print('TT settings', len(vectors), 'JSON bytes', sum(map(len, vectors)), 'vector SHA256', sha256(raw).hexdigest())


def check(doc, nd, t):
    root = doc['functions']['0']
    require(len(root['fields']) == 26 and len(root['links']) == 18 and
            len(set(root['links'].values())) == 10, 'root operands')
    table = C['check'](doc, nd, t, roots=(ROOT,), collect=())
    require(table == (HERE/'oracle.tsv').read_text(), 'destinations')
    return table


def controls(doc, nd, t):
    for label, error in [('location', 'data content'), ('bool', 'node body 0x4651d20')]:
        copy = deepcopy(doc)
        root = copy['functions']['0']
        if label == 'location':
            # Column 42 at the RawValue fallback belongs to serde_json's writer.
            loc, = [d for off, _, _, d in root['rel'] if off == 610]
            loc[1] = loc[1][:-8] + '2b000000'
        else:
            helper = copy['functions'][root['links']['507']]
            body = bytearray.fromhex(helper['code'])
            body[0] ^= 1
            helper['code'] = body.hex()
        try:
            check(copy, nd, t)
        except ValueError as exc:
            require(str(exc).startswith(error), str(exc))
        else:
            raise ValueError('accepted '+label)
    print('changed source column and boolean helper rejected')


if __name__ == '__main__':
    raw = lzma.decompress((HERE/'oracle.json.xz').read_bytes())
    vectors = lzma.decompress((HERE/'oracle.txt.xz').read_bytes())
    if len(sys.argv) == 2:
        d = Path(sys.argv[1])
        obj = C['extract'](d, tag='change', size=899, name_fragment='13change_pretty')
        require(C['encoded'](obj) == raw, 'Rust object records')
        require((d/'vectors.jsonl').read_bytes() == vectors, 'Rust encodings')
        print('fresh compiler records and vectors verified')
    params = json.loads(raw), R['N'].Node(R['E'].Image()), uc.load_target()
    check(*params)
    controls(*params)
    replay(vectors)
