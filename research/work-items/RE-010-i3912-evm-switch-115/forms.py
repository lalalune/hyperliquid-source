"""RE-010 #3912. Read action 65 under selector zero and compare both serializers."""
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
cv = runpy.run_path(str(HERE.parent / 'RE-010-i3912-validator-signer-selectors-115/forms.py'))
W, X, text, spellings, SHA = (cv[k] for k in ('W', 'X', 'text', 'spellings', 'SHA'))
ACTION, KEY = text('evmUserModify'), text('usingBigBlocks')
PREFIX = text('type') + ACTION


def inputs():
    yield b'\x81' + PREFIX
    yield b'\x91' + ACTION
    for value in (b'\xc0', b'\xc2', b'\xc3', b'\x00', b'\x01', b'\x90', b'\xa0', b'\xc4\x00'):
        yield b'\x92' + ACTION + value
        yield b'\x93' + ACTION + value + b'\xc3'
        yield b'\x82' + PREFIX + KEY + value
    for value in (b'\xc0', b'\xc2', b'\xc3'):
        for key in (*spellings(0, 'usingBigBlocks'), b'\x01', b'\xc0'):
            yield b'\x82' + PREFIX + key + value
        for key in (KEY, b'\x00', text('unknown')):
            yield b'\x83' + PREFIX + KEY + value + key + b'\xc3'


def main():
    check_manifest()
    image = X.load_image(expected=SHA)
    lines = ['input\ttag\twritten\tnamed']
    accepted = 0
    for msg in dict.fromkeys(inputs()):
        tag, raw, named = W.run(image, msg)
        W.need(tag in (0xc0, 0x1a2), 'unexpected status')
        if tag == 0x1a2:
            accepted += 1
            value = msg[-1:] if msg != b'\x81' + PREFIX else b'\xc0'
            W.need(named == b'\x82' + PREFIX + KEY + value, 'named form')
            W.need(raw == b'\x00\x92' + ACTION + value, 'written form')
        lines.append('\t'.join((msg.hex(), hex(tag), raw.hex() or '-', named.hex() or '-')))
    data = '\n'.join(lines) + '\n'
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    W.need(data == path.read_text(), 'changed output')
    print(SHA, 'accepted', accepted, 'refused', len(lines)-1-accepted)


if __name__ == '__main__':
    main()
