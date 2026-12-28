"""RE-010 #3912. Compare BB(i), BB(b) from MessagePack to the runtime HyperEvm fields."""
from pathlib import Path
import hashlib
import runpy
import sys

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
PACKETS = HERE.parent
sys.path.insert(0, str(PACKETS / 'RE-010-i3912-exchange-receivers-115'))
from bole import W
sys.modules.pop('verify', None)
from held import CASES, H, Held, LAYOUTS, OUT, S, SHA, S_SIZE, VOTE, require, show, words, x

HYPER = PACKETS / 'RE-009-node115-abci-hyper-checkpoint'
checkpoint = runpy.run_path(str(HYPER / 'verify.py'))
v, s, binary, array = (checkpoint[k] for k in ('v', 's', 'binary', 'array'))
BB = b'\x82' + s('type') + s('VoteGlobalAction') + s('BB')
REST = words(1, 2, 3, 4)
ARENA = x.HEAP_BASE + 0x20000


def number(value):
    if value < 128:
        return bytes([value])
    for i, width in enumerate([1, 2, 4, 8]):
        if value < 1 << (width * 8):
            return bytes([0xcc+i]) + value.to_bytes(width, 'big')
    raise ValueError(value)


def address(key):
    return b'\xd9\x2a0x' + (bytes([key])*20).hex().encode()


def wire(rows):
    if rows is None:
        return BB + s('b')
    items = [b'\x92' + address(k) + number(val)
             for k, val in reversed(rows)]
    return BB + b'\x81' + s('i') + array(items)


def read(img, message):
    m, heap = W.BASE.machine(img)
    m.step_limit = 8_000_000
    mem = m.memory
    for slot, fake, hook in ((W.V.BCMP, 0xfeed1000, W.V.bcmp), (W.MEMCMP, 0xfeed1008, W.memcmp)):
        mem.statics[slot] = fake
        m.slots[fake] = m.calls[fake] = hook
    mem.statics[W.CPU] = 1
    mem.put_bytes(W.V.SRC, b'\0' + message)
    m.run(W.V.SELECT, {x.RDI: W.V.OUT, x.RSI: W.V.SRC, x.RDX: len(message)+1, x.RCX: 1})
    return mem.bytes_at(W.V.OUT, 40), {p: mem.bytes_at(p, n) for p, n in heap.live.items()}


def play(reader, initial, rig, label, old, rows, vote, stopped):
    layout = 'expanded' if label == 'C' else 'compact'
    base = v.offset(reader.im, v.EXCHANGE[31], layout)
    put, ul, ub = [base + checkpoint['LAYOUT'][i][3] for i in (9, 10, 11)]
    require(put == (0x42f0 if label == 'C' else 0x3780) and ub == put+56, 'offset')
    rig.begin()
    rig.arena = ARENA
    rig.reports = []
    mem = rig.memory
    native, blocks = vote
    for p, data in blocks.items():
        require(p >= W.BASE.ARENA, 'overlapping reader allocation')
        mem.put_bytes(p, data)
        rig.live[p] = len(data)
    mem.put_bytes(VOTE, native)
    require(native[:8] == words(95), 'BB tag')
    if rows is None:
        require(native[8:16] == words((1 << 63)+5), 'b tag')
    else:
        require(rig.values(VOTE+8)[0] == show(rows), 'i payload')
    before = bytearray(S_SIZE)
    before[put:put+32] = rig.ring(old, True)
    before[ub:ub+32] = REST
    before[ul] = stopped
    mem.put_bytes(S, bytes(before))
    mem.put_bytes(OUT, bytes(112))
    rig.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
    status = mem.read(OUT, 2)
    entries = dict(old)
    expected_status = 0x1a2
    if rows is None:
        before[ub:ub+32] = bytes(32)
    elif all(amount < (1 << 64)//20 for _, amount in rows):
        for k, amount in rows:
            entries[k] = max(0, entries.get(k, 0)-amount)
        before[put:put+32] = mem.bytes_at(S+put, 32)
    else:
        expected_status = 0x154
    require(status == expected_status and mem.bytes_at(S, S_SIZE) == before, 'state')
    ordered = sorted(entries.items())
    require(rig.values(S+put)[0] == show(ordered), 'held')
    r, original = initial
    r.m.memory.put_bytes(ARENA, mem.bytes_at(ARENA, rig.arena - ARENA))
    data = bytearray(original)
    for index in (9, 10, 11):
        _, src, _, dst, width = checkpoint['LAYOUT'][index]
        data[src:src+width] = mem.bytes_at(S+base+dst, width)
    raw = checkpoint['runtime'](reader, r, bytes(data), layout, 0)
    balances = array([b'\x92' + address(k) + number(amount) for k, amount in ordered])
    fields = (s('put') + balances + s('ul') + bytes([0xc2+stopped])
              + s('ub') + binary((REST if rows is not None else bytes(32))[::-1]) + s('ft'))
    require(raw.count(fields) == 1, 'checkpoint put/ul/ub')
    return f'{status:x}', hashlib.sha256(raw).hexdigest()


def main():
    check_manifest()
    img = x.load_image(expected=SHA)
    print(SHA, flush=True)
    reader = checkpoint['make_reader'](img)
    initial = checkpoint['accepted'](reader, (HYPER / 'genesis-31.rmp').read_bytes())
    require(initial[0].m.heap.next < ARENA, 'heap overlap')
    # Redirect the high 16-byte store to the low half. A low-word-only
    # check incorrectly accepts this control.
    require(img.blob[img.offset(0x28d4565)] == 0xc8, 'reset displacement')
    branch, = H.jcc_sites(img, 0x28d581c, 0x28d5822)
    for name, patch, rows in [('reset', {0x28d4565: 0xb8}, None),
                              ('limit', H.flip(img, branch), [(1, 10)])]:
        try:
            play(reader, initial, Held(img, patch), 'A', [(1, 10)], rows, read(img, wire(rows)), 1)
        except ValueError as error:
            require(str(error) == 'state', 'control failure')
            print(name, 'control detected', flush=True)
        else:
            raise ValueError(name)
    rig = Held(img)
    for i, (old, rows) in enumerate(CASES + [([], None), ([(1, 10), (3, 1)], None)]):
        message = wire(rows)
        vote = read(img, message)
        for stopped in [0, 1]:
            result = [play(reader, initial, rig, label, old, rows, vote, stopped) for label in 'ABC']
            require(result[0] == result[1] == result[2], 'layouts')
            print(i, stopped, hashlib.sha256(message).hexdigest(), *result[0], flush=True)


if __name__ == '__main__':
    main()
