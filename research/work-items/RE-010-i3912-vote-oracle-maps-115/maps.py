"""Read both oracle maps after #115 iii and ppp. Only interpret pinned instructions."""
from pathlib import Path
import hashlib
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/src/global_actions/oracle_map.rs', '../../../src/exchange/tests/global_oracle_maps_115.rs'})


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
from replay import cap, H, LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

LONG = 'π' * 50
NAMES = ['A', 'B', 'C', LONG]


class Limits(Rig):
    def vote(self, label, word, rows):
        handler, _, _, registry = LAYOUTS[label]
        self.begin()
        self.seen.clear()
        mem = self.memory

        def put(buf):
            addr = self.take(len(buf))
            mem.put_bytes(addr, buf)
            return addr

        def string(text):
            if text is None:
                return words(1 << 63, 0, 0)
            raw = text.encode()
            return words(len(raw), put(raw) if raw else 1, len(raw))

        def ring(entries):
            return words(len(entries), put(b''.join(entries)) if entries else 8, 0, len(entries))

        universe = b''.join(string(name) + words(prec << 40) for name, prec in zip(NAMES, [0, 2, 6, 4]))
        names = put(universe)
        house = bytearray(0x510)
        house[:24] = words(len(NAMES), names, len(NAMES))
        for j, pos in enumerate([0x278, 0x298]):
            house[pos:pos+32] = ring([words(0, 42+j), words(2, 33+j)])
        at = put(bytes(house))
        state = bytearray(S_SIZE)
        state[registry:registry+24] = words(1, at, 1)
        mem.put_bytes(S, bytes(state))
        mem.put_bytes(VOTE, words(word) + ring([string(key) + string(value) for key, value in rows]))
        mem.put_bytes(OUT, bytes(0x70))
        self.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        status = mem.read(OUT, 2)
        require(0x46c73f0 in self.seen, 'missing conversion')
        require((0x38b7c70 in self.seen) == (status == 0x1a2), 'write on failure')
        require(mem.bytes_at(S, S_SIZE) == state and mem.bytes_at(at, 0x278) == house[:0x278]
                and mem.bytes_at(at+0x2b8, 0x258) == house[0x2b8:]
                and mem.bytes_at(names, len(universe)) == universe, 'unrelated write')
        result = [hex(status)]
        for pos in [0x278, 0x298]:
            capacity, p, head, length = struct.unpack('<4Q', mem.bytes_at(at+pos, 32))
            require(length <= capacity <= 64, 'unexpected map layout')
            values = [struct.unpack('<QQ', mem.bytes_at(p + 16*((head+j) % capacity), 16))
                      for j in range(length)]
            require(len(dict(values)) == length, 'duplicate asset')
            result.append(','.join(f'{key}={v}' for key, v in sorted(values)) or '-')
        return result


CASES = [
    '-', 'A=-', 'B=-', 'A=-,C=-', 'A=2,C=3', 'B=1.25,A=-,C=3.5', 'A=2,A=3',
    'A=1,A=-', 'A=-,A=3', 'A=2,B=bad', 'B=1,C=0', 'C=-,B=2,Z=-',
    'Z=-', 'Z=bad', 'a=3', 'A=bad,Z=3', 'A=0,Z=1', 'B=2,A=3,C=4',
    LONG+'=1.125', LONG+'a=-', 'A=2,'+LONG+'a=3', 'Z='+'9'*101, 'A='+'0'*99+'1',
    'A='+'0'*100+'1', 'A='+'1'*100, 'Z=-*10000', 'Z=-*10001',
]
CASES += ['A='+v for v in ('', '0', '-0', '0.0000005', '0.00000051', '0.0000015',
    '0.0000025', '1.2345678', '-1', '1e-5', '1_2.5', '1e3', 'x', '9223372036854.775806',
    '9223372036854.775807', '1.000000000000000000000000000056')]
CASES += ['C='+v for v in ('0.49', '0.5', '0.51', '1.5', '2.5', '3.5')]


def inputs(spec):
    if spec == '-':
        return []
    if '*' in spec:
        # Deliberately constructed native rows. Only count and the first key matter.
        count = int(spec.split('*')[1])
        return [('Z', None)] + [('A', None)] * (count - 1)
    return [(k, None if v == '-' else v) for k, v in (pair.split('=') for pair in spec.split(','))]


def main():
    image = x.load_image(expected=SHA)
    print(SHA)
    cap.USED = x.HEAP_SIZE
    rig = Limits(image)
    table = ['word\tchanges\tstatus\tpmpo\tpmep']
    for word in (122,129):
        for spec in CASES:
            outputs = [rig.vote(label, word, inputs(spec)) for label in LAYOUTS]
            require(outputs[0]==outputs[1]==outputs[2], (spec, outputs))
            table.append('\t'.join((str(word), spec, *outputs[0])))
        print(word, len(CASES), 'cases on each of', len(LAYOUTS), 'executors')
    data = ('\n'.join(table)+'\n').encode()
    path = HERE / 'maps.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(data == path.read_bytes(), 'different results')
    print(hashlib.sha256(data).hexdigest())
    for site, spec in [(0x46c7448, 'Z=-'), (0x46c76d8, 'A=2'), (0x46c7753, 'C=1.5'),
                       (0x46c7835, 'C=1.5')]:
        branch, = H.jcc_sites(image, site, site + (2 if site == 0x46c7448 else 6))
        changed = Limits(image, H.flip(image,branch))
        rows = inputs(spec)
        require(changed.vote('A',122,rows) != rig.vote('A',122,rows), 'unchanged result')
        print(f'{site:#x} reversed branch changed {spec}')


if __name__ == '__main__':
    check_manifest()
    main()
