"""Check the six validator and signer variants through #115's body reader and both writers."""
from collections import Counter
from pathlib import Path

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
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
PACKET = HERE.parent / 'RE-010-i3912-written-action-bodies'
# Use the sibling reader's import order (it has a module named verify).
sys.path.insert(0, str(PACKET))
from order import W, X

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TYPES = [
    ('CValidatorAction', ['register', 'changeProfile', 'unregister'], 0x39432f0, 0x4454de0),
    ('CSignerAction', ['unjailSelf', 'jailSelf', 'voteJail'], 0x3948b00, 0x4682780),
]


def text(value):
    return bytes([0xa0 + len(value)]) + value.encode()


def spellings(i, name):
    yield text(name)
    for start in (0xc4, 0xd9):
        for j in range(3):
            yield bytes([start+j]) + len(name).to_bytes(1 << j, 'big') + name.encode()
    yield bytes([i])
    for j in range(8):
        yield bytes([0xcc+j]) + i.to_bytes(1 << (j % 4), 'big')
    yield b'\x03'
    yield b'\xcc\x03'
    yield b'\xcf' + (2**32+i).to_bytes(8, 'big')
    yield b'\xc4\x01' + bytes([i])
    yield text(name[:-1])
    yield text(name+'x')
    yield b'\xc2'
    yield b'\xc3'


def main():
    check_manifest()
    im = X.load_image(expected=SHA)
    print(SHA, flush=True)
    rows = ['type\tvariant\tordinal\tkey\tstatus\tnamed\twritten']
    counts = Counter()
    vectors = [line.split('\t') for line in (PACKET / 'vectors.tsv').read_text().splitlines()[1:]]
    make = W.BASE.machine
    seen = set()

    def trace(*args):
        m, heap = make(*args)
        m.seen = seen
        return m, heap

    with patch.object(W.BASE, 'machine', trace):
        for kind, names, parent, visitor in TYPES:
            head = b'\x82\xa4type' + text(kind)
            for index, name in enumerate(names):
                seed = head + text(name)
                named = next((bytes.fromhex(r[2]) for r in vectors if r[5] == '=' and r[2].startswith(seed.hex())), None)
                if name == 'unjailSelf':
                    named = seed + b'\xc0'
                ok, written, form = W.run(im, named)
                W.need(ok == 0x1a2 and form == named and written.startswith(b'\0'+seed), 'canonical')
                for key in spellings(index, name):
                    results = []
                    for source in (named, written[1:]):
                        seen.clear()
                        tag, body, signed = W.run(im, head + key + source[len(seed):])
                        W.need((tag, body, signed) in [(0xc0, b'', b''), (ok, written, form)], 'outcome')
                        if tag == ok:
                            W.need(parent in seen and (visitor in seen) == (0xc4 <= key[0] <= 0xc6), 'selector')
                        results.append(tag)
                        counts[hex(tag)] += 1
                    W.need(results[0] == results[1], 'container difference')
                    rows.append('\t'.join([kind, name, str(index), key.hex(), hex(tag), named.hex(), written.hex()]))
                print(name, hex(parent), hex(visitor), dict(counts), flush=True)
    raw = ('\n'.join(rows)+'\n').encode()
    output = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        output.write_bytes(raw)
    W.need(output.read_bytes() == raw, 'forms.tsv')


if __name__ == '__main__':
    main()
