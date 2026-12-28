"""RE-010 #3912. Vote ii through the three executors, checkpoint and contract request."""
from hashlib import sha256
from pathlib import Path
import runpy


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

BASE = Path(__file__).resolve().parents[1]
wire = runpy.run_path(str(BASE / 'RE-010-i3912-usdc-vote-checkpoint-115/verify.py'))
spot = runpy.run_path(str(BASE / 'RE-004-i3908-spot-token-records/emulate.py'))
cp, v, s = (wire[k] for k in ('checkpoint', 'v', 's'))
from held import LAYOUTS, OUT, S, S_SIZE, SHA, VOTE, Held, require, words, x


def decoded(image, key, index):
    prefix = b'\x82' + s('type') + s('VoteGlobalAction') + s(key)
    for code in (0, 1, 0xc0, 0xc4, 0xa0):
        bad, _ = wire['read'](image, prefix + bytes([code]))
        require(bad[:8] == words(wire['W'].V.ERR) and bad[16:18] == b'\xc0\0', 'non-boolean')
    for flag in (0, 1):
        msg = prefix + bytes([0xc2+flag])
        data, heap = wire['read'](image, msg)
        require(data[:9] == words(index) + bytes([flag]) and not heap, 'vote reader')
        print(key, msg.hex(), data[:9].hex())
        yield data


def apply(rig, label, payload, old, value, switch, evm):
    rig.begin()
    mem = rig.memory
    mem.put_bytes(VOTE, payload)
    state = bytearray([0xa5])*S_SIZE
    state[switch] = old
    state[evm] = 1-old
    mem.put_bytes(S, state)
    mem.put_bytes(OUT, bytes(112))
    rig.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
    require(mem.read(OUT, 2) == 0x1a2, 'vote status')
    state[switch] = value
    require(mem.bytes_at(S, S_SIZE) == state, 'entire exchange')
    return mem.read(S+switch, 1)


def main():
    check_manifest()
    image = x.load_image(expected=SHA)
    print(SHA)
    ii = list(decoded(image, 'ii', 77))
    ee = list(decoded(image, 'ee', 73))
    rig = Held(image)
    reader = cp['make_reader'](image)
    original = (wire['HYPER'] / 'genesis-31.rmp').read_bytes()
    narrow, seed = cp['accepted'](reader, original)
    _, m, state = spot['setup']()
    _, src, _, dst, width = cp['LAYOUT'][7]
    name = 'l1_transfers_enabled'
    require(cp['NAMES'][7] == name and width == 1, 'field')
    for label in LAYOUTS:
        long = label == 'C'
        layout = 'expanded' if long else 'compact'
        base = v.offset(reader.im, v.EXCHANGE[31], layout)
        switch, evm = base + dst, 0x4e1d if long else 0x42ad
        require(switch == spot['OFF_SWITCH'] + (0xb70 if long else 0), 'same request flag')
        for old in (0, 1):
            for flag in (0, 1):
                result = apply(rig, label, ii[flag], old, flag, switch, evm)
                data = bytearray(seed)
                data[src] = result
                raw = cp['runtime'](reader, narrow, bytes(data), layout, 0)
                require(raw.count(s(name)+bytes([0xc2+result])) == 1, 'checkpoint flag')
                for chain in range(4):
                    op = (6, 2, 'U', 'c1/0', f'-/-/{result}', chain)
                    _, before, tag, after = spot['run_case'](m, state, op)
                    refused = chain == 3 and result == 0
                    expected = '-' if refused else '2='+spot['C1'].hex()+'/0'
                    require(before == '-' and tag == ('0x91' if refused else 'done') and after == expected,
                            'request gate')
                    print(label, hex(switch), old, flag, sha256(raw).hexdigest(), chain, tag, after)
                # Neighbor vote ee writes evm_enabled. Exchange bytes outside
                # that field, including the request flag, must remain intact.
                apply(rig, label, ee[flag], old, flag, evm, switch)
    print('12 ii, 12 ee, 48 contract requests, 10 malformed controls')


if __name__ == '__main__':
    main()
