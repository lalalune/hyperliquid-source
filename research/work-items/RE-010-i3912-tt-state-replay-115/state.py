"""RE-010 #3912. Interpret TT on a non-empty synthetic reference oracle."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/tests/tt_state_replay_115.rs'})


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

sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-hl-only-perps-115'))
from replay import H, LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

BOUND = 0xccccccccccccccc
# Each specification gives n, r, k, c and m. Dash means absent.
EMPTY = '-:-:-:-:-'
PATCH = '88:0.5:1:0:1'
CHANGES = [
    (EMPTY, '-', '-'), (PATCH, 'B=' + PATCH, '0=' + PATCH),
    ('0:-:0:-:0', 'B=-:0.125:-:1:2', '1=12:-:-:-:-'),
    (EMPTY, 'B=' + EMPTY, '1=' + EMPTY),
    (PATCH, 'C=9:-:-:-:-,A=17:-:1:-:1', '1=' + EMPTY + ',0=' + PATCH),
    (PATCH, 'B=' + EMPTY + ',Z=' + PATCH, '-'),
    (PATCH, 'Z=-:2:-:-:-', '-'),
    (PATCH, 'B=' + PATCH + ',Z=-:x:-:-:-', '0=-:1:-:-:-'),
    (PATCH, 'B=' + PATCH, '0=-:1:-:-:-'),
    (PATCH, 'B=' + EMPTY, '1=-:bad:-:-:-'),
    (PATCH, 'A=' + PATCH + ',B=-:1:-:-:-', '-'),
    (PATCH, 'π' * 50 + '=' + PATCH, '-'),
    (PATCH, 'π' * 50 + 'a=' + PATCH, '-'),
    (f'{BOUND-1}:-:-:-:-', '-', '-'),
    (f'{BOUND}:x:-:-:-', '-', '-'),
    (f'{2**64-1}:-:-:-:-', '-', '-'),
    (PATCH, 'A=' + EMPTY, f'1={BOUND}:-:-:-:-'),
]
CHANGES += [('-:' + text + ':-:-:-', '-', '-') for text in (
    '0', '-0', '-0.1', '1', '2', '0.999', '0.1', '0.00000001', '1e-5',
    'what', '0' * 100, '0' * 101, '0.99999999999999999',
)]


def entries(text):
    if text != '-':
        for entry in text.split(','):
            yield entry.split('=')


def fields(n, r, k, c, mode):
    return ':'.join((str(n) if n is not None else '-', f'{r:016x}' if r is not None else '-',
                     str(k), str(c), str(mode)))


class TT(Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        relative = image.relative()
        require([relative[p] for p in (0x64e1888, 0x64e61e8, 0x64e7460)] ==
                [H.SIGNED, H.UNSIGNED, 0x63f0080], 'binary64 support calls')
        self.slots.update({H.SIGNED: self.signed, H.UNSIGNED: self.unsigned})
        allowed = self.real

        class WithPowi:
            def __contains__(self, addr):
                return addr in allowed or addr == 0x63f0080

        self.real = WithPowi()

    def vote(self, label, case):
        d, o, s = case
        handler, _, _, registry = LAYOUTS[label]
        self.begin()
        self.seen.clear()
        mem = self.memory

        def put(buf):
            addr = self.take(len(buf))
            mem.put_bytes(addr, buf)
            return addr

        def string(text):
            raw = text.encode()
            return words(len(raw), put(raw), len(raw))

        def ring(rows):
            return words(len(rows), put(b''.join(rows)) if rows else 8, 0, len(rows))

        def setting(spec):
            n, r, k, c, m = spec.split(':')
            text = words(1 << 63, 0, 0) if r == '-' else string(r)
            tags = [empty if f == '-' else int(f) for f, empty in zip((k, c, m), (2, 2, 3))]
            return words(int(n != '-'), 0 if n == '-' else int(n)) + text + struct.pack('<BBB5x', *tags)

        names = ['A', 'B', 'C', 'π' * 50]
        names_at = put(b''.join(string(name) + words(0) for name in names))
        house = bytearray(0x510)
        house[:24] = words(len(names), names_at, len(names))
        # Native and market B disjoint from the common setting. Every field is present.
        seed = struct.pack('<QQQdBBB5x', 1, 11, 1, 0.75, 0, 1, 2)
        house[0x1a0:0x1c0] = ring([words(0x100, 0) + seed, words(0x101, 1) + seed])
        house[0x1c0:0x1d8] = struct.pack('<QdBBB5x', 44, 0.25, 2, 0, 1)
        at = put(bytes(house))
        state = bytearray(S_SIZE)
        state[registry:registry+24] = words(1, at, 1)
        mem.put_bytes(S, bytes(state))
        assets = ring([string(name) + setting(spec) for name, spec in entries(o)])
        scalar = ring([words(int(key)) + setting(spec) for key, spec in entries(s)])
        mem.put_bytes(VOTE, words(109) + setting(d) + assets + scalar)
        mem.put_bytes(OUT, bytes(0x70))
        self.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        status = mem.read(OUT, 2)
        require((0x42096d0 in self.seen) == (status == 0x1a2), 'settings write on failure')
        require(mem.bytes_at(S, S_SIZE) == state and mem.bytes_at(at, 0x1a0) == house[:0x1a0] and
                mem.bytes_at(at + 0x1d8, 0x338) == house[0x1d8:], 'unrelated changes')
        n, r, mode, k, c = struct.unpack('<QQBBB5x', mem.bytes_at(at + 0x1c0, 24))
        common = fields(n, r, k, c, mode)
        cap, ptr, head, length = struct.unpack('<4Q', mem.bytes_at(at + 0x1a0, 32))
        require(length <= cap <= 128, 'small ring only')
        overrides = {}
        for i in range(length):
            row = ptr + 56 * ((i + head) % cap)
            kind, tag = mem.bytes_at(row, 2)
            name = str(tag) if kind == 0 else f'{tag}.{mem.read(row+8, 8)}'
            require(kind <= 1 and name not in overrides, 'bad key')
            nt, n, rt, r, k, c, mode = struct.unpack('<QQQQBBB5x', mem.bytes_at(row + 16, 40))
            require(nt <= 1 and rt <= 1, 'bad option')
            overrides[name] = fields(n if nt else None, r if rt else None, k, c, mode)
        records = ','.join(f'{key}={overrides[key]}' for key in sorted(overrides)) or '-'
        detail = str(mem.read(OUT + 8, 8)) if status == 0x154 else '-'
        return f'{status:x}', detail, common, records


def main():
    image = x.load_image(expected=SHA)
    print(SHA)
    rig = TT(image)
    lines = ['d\to\ts\tstatus\tdetail\tcommon\toverrides']
    for case in CHANGES:
        answers = [rig.vote(label, case) for label in LAYOUTS]
        require(len(set(answers)) == 1, str(case))
        lines.append('\t'.join((*case, *answers[0])))
    data = ('\n'.join(lines) + '\n').encode()
    path = HERE / 'states.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(data == path.read_bytes(), 'state mismatch')
    print(len(CHANGES), 'cases per executor', hashlib.sha256(data).hexdigest())
    for site, index in [(0x46c83fc, 13), (0x46c844f, 17), (0x46c84ce, 19), (0x46c84dc, 20)]:
        row, = H.jcc_sites(image, site, site + 6)
        mutant = TT(image, H.flip(image, row))
        require(mutant.vote('A', CHANGES[index]) != rig.vote('A', CHANGES[index]), 'missed change')
        print(f'{site:#x} reversed branch changed case {index}')


if __name__ == '__main__':
    check_manifest()
    main()
