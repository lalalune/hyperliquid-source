"""RE-010 #3912. Perp registration through #115's signed body reader and both writers."""
from collections import Counter
from itertools import permutations
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
f = runpy.run_path(str(HERE.parent / 'RE-010-i3912-spot-profile-keys-115/forms.py'))
W, X, encode, keys, text = (f[x] for x in ('W', 'X', 'encode', 'keys', 'text'))
SHA = f['cv']['SHA']
COMMON = dict(coin='Q', szDecimals=1, oraclePx='3', marginTableId=2)
SCHEMA = dict(fullName='F', collateralToken=5, oracleUpdater=None, isStar=True)
REQUESTS = dict(registerAsset=dict(COMMON, onlyIsolated=True),
                registerAsset2=dict(COMMON, marginMode='normal'))


def structures(obj):
    for order in permutations(obj):
        yield 'order', encode({k: obj[k] for k in order})
    for i in range(1 << len(obj)):
        yield 'subset', encode({k: obj[k] for j, k in enumerate(obj) if i >> j & 1})
    yield 'extra', encode(dict(obj, other=[None]))
    for i, key in enumerate(obj):
        for raw in keys(i, key, len(obj)):
            yield key, encode(obj).replace(text(key), raw, 1)
        pair = text(key) + encode(obj[key])
        yield 'duplicate', bytes([0x81 + len(obj)]) + encode(obj)[1:] + pair
    values = list(obj.values()) + [None]
    for n in range(len(values)+1):
        yield 'array', encode(values[:n])


def actions():
    for i, (name, request) in enumerate(REQUESTS.items()):
        parent = dict(maxGas=1, assetRequest=request, dex='Z', schema=SCHEMA)
        prefix = b'\x82' + text('type') + text('perpDeploy')
        base = prefix + text(name) + encode(parent)
        for key in keys(i, name, 18):
            yield name, 'selector', prefix + key + encode(parent)
        for level, obj in [('parent', parent), ('request', request), ('schema', SCHEMA)]:
            for field, raw in structures(obj):
                yield name, level+'.'+field, base.replace(encode(obj), raw, 1)
        for field in ('dex', 'coin', 'oraclePx', 'fullName'):
            raw = encode({**parent, **request, **SCHEMA}[field])
            for v in [b'\xc4\1A', b'\xd9\1A', b'\xa1\xff', b'\xc0', b'\x01']:
                yield name, field, base.replace(text(field)+raw, text(field)+v)
        for field in ('szDecimals', 'marginTableId', 'maxGas', 'collateralToken'):
            raw = text(field)+encode({**parent, **request, **SCHEMA}[field])
            for j in range(8):
                width = 1 << (j % 4)
                for n in (1, (1 << (8*width))-1):
                    v = bytes([0xcc+j])+n.to_bytes(width, 'big')
                    yield name, field, base.replace(raw, text(field)+v)
        for address in [b'A'*19, b'A'*20, b'A'*21, '0x'+'aa'*20, 'AA'*20]:
            yield name, 'address', base.replace(encode(SCHEMA), encode(dict(SCHEMA, oracleUpdater=address)))
        for mode in [None, False, True, 0, 1, 2, 3, 'normal', 'noCross', 'strictIsolated',
                     b'normal', 'x', {'normal': None}]:
            field = list(request)[-1]
            yield name, field, base.replace(encode(request), encode(dict(request, **{field: mode})))
        if i == 1:
            for j, mode in enumerate(('normal', 'noCross', 'strictIsolated')):
                for k in keys(j, mode, 3):
                    yield name, 'modeMap', base.replace(text('normal'), b'\x81'+k+b'\xc0')
            for v in [b'\xc0', b'\x00', b'\x80', b'\xde\0\0', b'\x81\0\xc0', b'\x90', b'\xc2', b'\xa0']:
                yield name, 'modeValue', base.replace(text('normal'), b'\x81\x01'+v)
        child = [1, list(request.values()), 'Z', list(SCHEMA.values())]
        for n in (3, 4):
            child[3] = list(SCHEMA.values())[:n]
            yield name, 'compact', prefix + text(name) + encode(child)


def main():
    im = X.load_image(expected=SHA)
    print(SHA)
    make = W.BASE.machine
    seen = set()

    def trace(*args):
        m, h = make(*args)
        m.seen = seen
        return m, h

    counts = Counter()
    results = {}
    lines = ['input\ttag\twritten\tnamed']
    with patch.object(W.BASE, 'machine', trace):
        for name, case, data in actions():
            if data in results:
                continue
            seen.clear()
            tag, raw, named = W.run(im, data)
            W.need(tag in (0xc0, 0x1a2), 'body status')
            if case == 'selector' and tag == 0x1a2:
                sites = [(0x39f5470, 0x4691970), (0x3a22ee0, 0x4692410)][name == 'registerAsset2']
                W.need(set(sites) <= seen, name)
            results[data] = tag
            counts[name, hex(tag)] += 1
            lines.append('\t'.join((data.hex(), hex(tag), raw.hex() or '-', named.hex() or '-')))
    data = '\n'.join(lines)+'\n'
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    W.need(path.read_text() == data, 'changed forms')
    print(len(results), sorted(counts.items()))


if __name__ == '__main__':
    main()
