"""#3912. Read coin maps through the #115 signed action reader and both writers."""
from collections import Counter
from pathlib import Path
import runpy
import sys


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE.parent/'RE-010-i3912-hip3-deploy-names-115/forms.py'))
W, X, SHA, names, text, keys = (H[k] for k in ('W', 'X', 'SHA', 'NAMES', 'text', 'keys'))
encode = H['F']['encode']
FEE = dict(scale='1', growthMode=False)
SAMPLES = {6: 2, 7: None, 8: 'A', 9: '0', 10: 'NaN', 12: 'noCross', 13: FEE}


def maps(i):
    value = encode(SAMPLES[i])
    for a, b in [('Z', 'A'), ('Z', 'Z'), ('ZA', 'Z'), ('Z', b'Z'), ('ZA', 'a'), ('', 'Z')]:
        yield b'\x82'+encode(a)+value+encode(b)+value
        yield encode([[a, SAMPLES[i]], [b, SAMPLES[i]]])
    for key in (b'\xa0', b'\xc4\1A', b'\xa1\xff', b'\xc4\1\xff', b'\x00', b'\xc0', b'\xd9\1A',
                b'\xa2\xcf\x80', b'\x91\xa1A'):
        yield b'\x81'+key+value
        yield b'\x91\x92'+key+value
    for p in (b'\x90', b'\x80', b'\xc0', b'\x91\xc0', b'\x91\x91\xa1A', b'\x92\x92\xa1A',
              b'\x91\x93\xa1A'+value+b'\xc0', b'\x91\x81\xa1A'+value, b'\x91\x92\xa1A'+value,
              b'\xdc\0\1\xdc\0\2\xa1A'+value, b'\xde\0\1\xa1A'+value):
        yield p
    for item in values(i):
        yield b'\x81\xa1Q'+item
        yield b'\x91\x92\xa1Q'+item


def values(i):
    for v in (None, True, False, 0, 1, '1', '', '0.0', b'1', b'', {}, [], 'normal', ['1', True]):
        yield encode(v)
    yield b'\xa1\xff'
    if i == 7:
        yield b'\xff'
        for j in range(8):
            width = 1 << (j % 4)
            for n in (1, (1 << (width*8))-1):
                yield bytes([0xcc+j])+n.to_bytes(width, 'big')
    if i == 12:
        for j, mode in enumerate(('normal', 'noCross', 'strictIsolated')):
            for k in keys(j, mode, 3):
                yield b'\x81'+k+b'\xc0'
            yield encode(mode)
            yield encode(mode.encode())
        for unit in (None, {}, [], 0, {'k': 1}):
            yield encode({'noCross': unit})
    if i == 13:
        for v in (FEE, dict(FEE, extra=1), dict(growthMode=True, scale=b'1'), dict(scale='A'),
                  dict(growthMode=True), dict(scale='B', growthMode=0), ['a'], ['a', False, True]):
            yield encode(v)
        for j, key in enumerate(FEE):
            for k in keys(j, key, 2):
                yield encode(FEE).replace(text(key), k)
            yield b'\x83'+encode(FEE)[1:]+text(key)+encode(FEE[key])


def main():
    check_manifest()
    image = X.load_image(expected=SHA)
    print(SHA)
    seen = set()
    lines = ['input\ttag\twritten\tnamed']
    totals = Counter()
    for i in SAMPLES:
        prefix = b'\x82\xa4type'+text('perpDeploy')+text(names[i])
        counts = Counter()
        for payload in maps(i):
            data = prefix+payload
            if data in seen:
                continue
            seen.add(data)
            tag, raw, named = W.run(image, data)
            W.need(tag in (0x1a2, 0xc0), 'status')
            if tag == 0x1a2:
                W.need(raw.startswith(b'\0'+prefix) and named.startswith(prefix), 'selector')
            counts[hex(tag)] += 1
            lines.append('\t'.join((data.hex(), hex(tag), raw.hex() or '-', named.hex() or '-')))
        totals.update(counts)
        print(names[i], dict(counts), flush=True)
    output = '\n'.join(lines)+'\n'
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(output)
    W.need(path.read_text() == output, 'changed forms')
    print(len(seen), dict(totals))


if __name__ == '__main__':
    main()
