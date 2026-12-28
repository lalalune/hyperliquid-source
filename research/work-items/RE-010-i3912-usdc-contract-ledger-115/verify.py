"""RE-010 #3912. Join the BB(l) reader to the three setters and Exchange field 47."""
import hashlib
from pathlib import Path

MANIFEST_EXTERNAL = frozenset({'../../../src/hl-node/src/block_actions/tests/usdc_votes/contract.rs', '../RE-010-i3912-exchange-receivers-115/contract.tsv', '../RE-010-i3912-usdc-vote-checkpoint-115/verify.py', '../RE-010-i3912-exchange-receivers-115/contract.py'})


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
import runpy

PACKETS = Path(__file__).resolve().parents[1]
wire = runpy.run_path(str(PACKETS / 'RE-010-i3912-usdc-vote-checkpoint-115' / 'verify.py'))
from contract import ADDRESSES, Contract, HERE, LAYOUTS, S, SHA, VOTE, require, words, x

v, s = wire['v'], wire['s']
KEY = ('exchange', 47)
NAME = s('initial_usdc_evm_system_balance')


class Decoded(Contract):
    def run(self, entry, args, stack=()):
        if entry == LAYOUTS[self.label][0]:
            require(args[x.RSI] == VOTE, 'proposal pointer')
            self.memory.put_bytes(VOTE, self.payload)
        return super().run(entry, args, stack)


def inputs(img):
    for idx, address in enumerate(ADDRESSES):
        for header in (b'\x81' + s('a'), b'\x91'):
            msg = wire['BB'] + b'\x81' + s('l') + header + b'\xd9\x2a0x' + address.hex().encode()
            data, heap = wire['read'](img, msg)
            require(data[:36] == words(95, (1 << 63)+1) + address and not heap, 'reader')
            print(idx, msg.hex(), data.hex())
            yield data


def checkpoint(reader, rig):
    layout = 'expanded' if rig.label == 'C' else 'compact'
    offset = v.offset(reader.im, v.EXCHANGE[47], layout)
    require(S + offset == rig.initial, 'field 47 offset')
    trace = []
    value = rig.memory.bytes_at(S + offset, 8)
    raw = v.write_frame(reader, {KEY: value}, rig.memory, layout, trace)
    field, = (r for r in trace if (r['scope'], r['index']) == KEY)
    lo, hi = field['begin'], field['end']
    require(raw[lo-len(NAME):lo] == NAME, 'field name')
    return raw[lo:hi]


def main():
    check_manifest()
    img = x.load_image(expected=SHA)
    print(SHA)
    reader = wire['checkpoint']['make_reader'](img)
    payloads = list(inputs(img))
    rows = (HERE / 'contract.tsv').read_bytes()
    print('contract.tsv', hashlib.sha256(rows).hexdigest())
    rig = Decoded(img)
    for mode in range(2):
        for label in LAYOUTS:
            count = 0
            digest = hashlib.sha256()
            for line in rows.decode().splitlines()[1:]:
                f = line.split('\t')
                step = int(f[6])
                if not step:
                    rig.seed(label, *map(int, f[:5]))
                idx = int(f[5][step])
                rig.payload = payloads[2*idx+mode]
                require(list(map(str, rig.vote(idx))) == f[7:], line)
                raw = checkpoint(reader, rig)
                require(raw == wire['number'](int(f[9])), 'limit bytes')
                digest.update(raw)
                count += 1
            require(count == 114, 'vote count')
            print(label, mode, count, digest.hexdigest(), flush=True)
    for label in LAYOUTS:
        for idx in (0, 3):
            rig.seed(label, -1, 24, 0, 8, 0)
            rig.memory.put_bytes(S+0xa8, words(0, 8, 0))
            rig.payload = payloads[2*idx]
            try:
                status = rig.vote(idx)[0]
            except x.Panicked as e:
                status = str(e)
            require(status == ('unwrap' if idx else '1a2'), 'empty token vector')
            print(label, 'no tokens', idx, status)
    # A one-byte change in an otherwise valid proposal must change the written contract.
    rig.seed('A', -1, 24, 0, 8, 0)
    changed = bytearray(payloads[6])
    changed[35] ^= 1
    rig.payload = bytes(changed)
    require(rig.vote(3)[6] == 4, 'last address byte')
    print('last-byte control detected')


if __name__ == '__main__':
    main()
