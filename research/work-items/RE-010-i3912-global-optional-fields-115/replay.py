"""RE-010 #3912. Exercise H, HH and QQ on the offline #115 serializer model."""
from itertools import product
from pathlib import Path
from hashlib import sha256
import struct
import sys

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

sys.path.insert(0, str(HERE.parent / 'RE-005-node115-global-votes'))
from votes import TARGET, require, setup, signing

# Native payload offsets, after the shared Action word.
VOTES = {
    52: (0x28edb97, 100, (2, 3, 3, 3)),  # p, a, w, s
    100: (0x28ec549, 64, (4,)),          # m
    107: (0x28ee5f0, 160, (3, 3)),      # e, a
}


def check_path(seen, word, tags):
    if word == 52:
        require({0x28bc285, 0x28bc2a1, 0x293de56} <= seen, 'H.a and H.w')
        require((0x293de82 in seen) == (2 in tags[1:3]), 'H nil flag')
        require((0x293de93 in seen) == (tags[1:3] != (2, 2)), 'H present flag')
    elif word == 100:
        require(0x25c639e in seen and (0x25c63a3 in seen) == (tags[0] == 3), 'HH.m')
        require((0x25c63a7 in seen) == (tags[0] != 3), 'HH present mode')
    else:
        require({0x28df29b, 0x28df32d, 0x293de56} <= seen, 'QQ.e and QQ.a')
        require((0x28df2a6 in seen) == (tags[0] == 2), 'QQ nil e')
        require((0x28df2c6 in seen) == (tags[0] != 2), 'QQ present e')
        require((0x293de82 in seen) == (tags[1] == 2), 'QQ nil a')
        require((0x293de93 in seen) == (tags[1] != 2), 'QQ present a')


def capture():
    image = signing.model.load_image(expected=TARGET)
    oracle = signing.Oracle(image)
    print(HERE.name, TARGET)
    for word, (arm, pos, limits) in VOTES.items():
        slot = image.offset(0x5fc954) + 4*(word-20)
        require(0x5fc954 + struct.unpack_from('<i', image.blob, slot)[0] == arm, 'selector')
        records = []
        for tags in product(*map(range, limits)):
            buf, objects = setup(word, 0)
            buf[pos:pos+len(tags)] = bytes(tags)
            encodings = []
            for named in (False, True):
                modes = []
                for human in (False, True):
                    oracle.rig.m.seen.clear()
                    modes.append(oracle.wire(word-0x86, buf, objects, named, human))
                    require(arm in oracle.rig.m.seen, 'vote arm')
                    check_path(oracle.rig.m.seen, word, tags)
                require(modes[0] == modes[1], 'unexpected data mode difference')
                encodings.append(modes[0])
            records.append((word, bytes(tags).hex(), *encodings))
        for column in (2, 3):
            require(len({r[column] for r in records}) == len(records), 'distinct settings')
        print(word, hex(arm), len(records), 'cases', 4*len(records), 'serializer calls')
        yield from records


if __name__ == '__main__':
    check_manifest()
    data = signing.table('word tags compact named', list(capture()))
    if len(sys.argv) == 2:
        Path(sys.argv[1]).write_text(data)
    else:
        require(data == (HERE / 'fields.tsv').read_text(), 'wire bytes')
