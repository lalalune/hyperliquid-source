"""#3912. Do BB(L) and BB(o) affect the HyperEvm field ul?"""
import hashlib
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/hl-node/src/block_actions/tests/usdc_votes.rs', '../../../src/hl-node/src/block_actions/tests/usdc_votes/stop.rs', '../RE-010-i3912-exchange-receivers-115/held.tsv', '../RE-011-i3917-bridge-switch-votes/oracle.tsv'})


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
B = HERE.parent / 'RE-011-i3917-bridge-switch-votes'
bridge = runpy.run_path(str(B / 'verify.py'))
vote = runpy.run_path(str(HERE / 'verify.py'))
H, S, SIZE = (bridge[k] for k in ('H', 'S', 'S_SIZE'))
x, v, s, checkpoint, require = (vote[k] for k in ('x', 'v', 's', 'checkpoint', 'require'))


def play(rig, label, reader, initial, payload, row):
    handler, _, _, _, _, base, switch = bridge['LAYOUTS'][label]
    layout = 'expanded' if label == 'C' else 'compact'
    _, src, _, dst, width = checkpoint['LAYOUT'][10]
    ul = v.offset(reader.im, v.EXCHANGE[31], layout) + dst
    require(width == 1 and ul == (switch or bridge['SWITCH_C']), 'ul')
    oaw = base + bridge['OAW']
    rig.begin()
    rig.reports = []
    m = rig.memory
    m.reset()
    data = bytearray(b'\x5a' * SIZE)
    data[ul], data[oaw] = int(row[2]), int(row[3])
    m.put_bytes(S, bytes(data))
    m.put_bytes(H.VOTE, payload)
    m.put_bytes(H.OUT, bytes(112))
    rig.run(handler, {x.RDI: H.OUT, x.RSI: H.VOTE, x.RDX: S})
    data[ul], data[oaw] = int(row[6]), int(row[7])
    require(m.read(H.OUT, 2) == int(row[4], 16), 'status')
    require(m.bytes_at(S, SIZE) == data, 'switch writes')
    require(rig.reports == [3] * int(row[8]), 'reports')
    r, original = initial
    hyper = bytearray(original)
    hyper[src] = m.read(S+ul, 1)
    raw = checkpoint['runtime'](reader, r, bytes(hyper), layout, 0)
    require(raw.count(s('ul') + bytes([0xc2+int(row[6])]) + s('ub')) == 1, 'ul writer')
    return hashlib.sha256(raw).hexdigest()


def main():
    check_manifest()
    img = x.load_image(expected=vote['SHA'])
    print(vote['SHA'])
    reader = checkpoint['make_reader'](img)
    initial = checkpoint['accepted'](reader, (vote['HYPER'] / 'genesis-31.rmp').read_bytes())
    rig = bridge['Rig'](img)
    count = 0
    for line in (B / 'oracle.tsv').read_text().splitlines()[1:]:
        row = line.split('\t')
        if row[0] not in ('L', 'o'):
            continue
        raw = vote['BB'] + b'\x81' + s(row[0]) + bytes([0xc2+int(row[1])])
        native, blocks = vote['read'](img, raw)
        expected = H.words(95, bridge['INNER'][row[0]]) + bytes([int(row[1])])
        require(native[:17] == expected and not blocks, 'BB bool')
        results = [play(rig, label, reader, initial, native, row) for label in 'ABC']
        require(len(set(results)) == 1, 'layouts')
        print(*row[:4], raw.hex(), *row[6:], results[0])
        count += 1
    require(count == 16, 'switch cases')


if __name__ == '__main__':
    main()
