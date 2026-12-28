"""Read the full Exchange buffer after BB(b), including adjacent latch bytes."""
import hashlib
from contract import LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

from pathlib import Path
HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

def main():
    check_manifest()
    print(SHA)
    rig = Rig(x.load_image(expected=SHA))
    for label, (handler, _, _, _) in LAYOUTS.items():
        off = 0x4328 if label == 'C' else 0x37b8
        for latch in [0, 1]:
            for flags in [0, (1 << 64)-1, 0x123456789abcdef0]:
                rig.begin()
                m = rig.memory
                data = bytearray([0xa5]*S_SIZE)
                data[off:off+32] = words(flags, 1, flags, flags ^ 42)
                data[off+34] = latch
                m.put_bytes(S, bytes(data))
                m.put_bytes(VOTE, words(95, (1 << 63)+5, 0))
                m.put_bytes(OUT, bytes(0x70))
                rig.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
                require(m.read(OUT, 2) == 0x1a2, 'status')
                data[off:off+32] = bytes(32)
                require(m.bytes_at(S, S_SIZE) == data, 'state')
                print(f'{handler:#x} +{off:#x} {latch} {flags:#x}', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
