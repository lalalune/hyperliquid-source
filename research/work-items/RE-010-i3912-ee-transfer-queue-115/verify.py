"""#3912. Trace VoteGlobalAction EE between the #115 wire reader and checkpoint writers."""
import hashlib
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/hl-node/src/block_actions/tests/failed_transfer_vote.rs'})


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
from bole import W, decode
sys.modules.pop('verify', None)  # contract uses the cap-market verifier
from contract import H, LAYOUTS, S, S_SIZE, OUT, VOTE, words, Rig, require, SHA, x

HYPER = PACKETS / 'RE-009-node115-abci-hyper-checkpoint'
checkpoint = runpy.run_path(str(HYPER / 'verify.py'))
v, s, binary = (checkpoint[k] for k in ('v', 's', 'binary'))
# Non-overlapping synthetic rows in the heap copied into both writers.
BUFFER = x.HEAP_BASE + 0x150000
RING, BYTES = BUFFER + 0x800, BUFFER + 0x1000
VTABLE, RELEASE = 0x63f3fc0, 0x1425740
WIRE = bytes.fromhex('82a474797065b0566f7465476c6f62616c416374696f6ea24545')


def record(i):
    data = (words(VTABLE, BYTES, 3, 0) + bytes([i+10])*32 + words(i+50, i+60, i+70)
            if i % 2 else bytes(88))
    return words(i, i+1, i+2, i+3, i) + data + b''.join(bytes([i+j])*20 for j in (1, 2, 3)) + bytes(4)


def named(i, details):
    def field(key, value):
        return s(key) + bytes([value])
    def blob(key, value):
        return s(key) + binary(value)
    optional = (b'\x85' + blob('destination_recipient', bytes([i+10])*32)
                + field('destination_chain_id', i+70) + field('gas_limit', i+50)
                + field('nonce', i+60) + blob('data', b'abc')) if details else b'\xc0'
    return (b'\x86' + field('token', i) + blob('system_address', bytes([i+1])*20)
            + blob('contract', bytes([i+2])*20) + blob('wei', words(i, i+1, i+2, i+3)[::-1])
            + blob('user', bytes([i+3])*20) + s('send_to_evm_data') + optional)


def emit(reader, initial, rig, layout, off, retained, pending):
    r, original = initial
    mem = rig.memory
    r.m.memory.put_bytes(BUFFER, mem.bytes_at(BUFFER, 0x1003))
    data = bytearray(original)
    data[0xb00:0xb38] = mem.bytes_at(S+off, 56)
    raw = checkpoint['runtime'](reader, r, bytes(data), layout, 0)
    for key, rows, following in [('l1_to_evm_erc20_queue', retained, 'l1_transfers_enabled'),
                                 ('ft', pending, 'mrb')]:
        encoded = bytes([0x90+len(rows)]) + b''.join(named(i, has_data) for i, has_data in rows)
        require(raw.count(s(key) + encoded + s(following)) == 1, key)
    return hashlib.sha256(raw).hexdigest()


def scenario(reader, initial, rig, decoded, label, head, entries, decisions):
    layout = 'expanded' if label == 'C' else 'compact'
    base = v.offset(reader.im, v.EXCHANGE[31], layout)
    off = base + checkpoint['LAYOUT'][6][3]
    require(off == (0x42b8 if label == 'C' else 0x3748), 'erc20 address')
    require(off+24 == base + checkpoint['LAYOUT'][12][3], 'ft address')
    rig.begin()
    mem = rig.memory
    mem.put_bytes(S, bytes(S_SIZE))
    mem.put_bytes(S+off, words(8, BUFFER, 1, 4, RING, head, len(entries)))
    mem.put_bytes(BUFFER, bytes(0x1000) + b'abc')
    mem.put_bytes(BUFFER, record(9))
    retained = [(9, True)]
    pending = [(int(t), int(t) % 2 == 1) for t in entries]
    for j, (i, _) in enumerate(pending):
        mem.put_bytes(RING + 192*((head+j) % 4), record(i))
    outputs = []
    for discard in decisions:
        rig.seen.clear()
        mem.put_bytes(OUT, bytes(112))
        mem.put_bytes(VOTE, decoded[discard])
        rig.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        require(mem.read(OUT, 2) == 0x1a2, 'return')
        drop = False
        if pending:
            i, drop = pending.pop(0)
            head = (head + 1) % 4
            if discard == '0':
                retained.append((i, False))
        require((RELEASE in rig.seen) == drop, 'optional drop')
        expected = bytearray(S_SIZE)
        expected[off:off+56] = words(8, BUFFER, len(retained), 4, RING, head, len(pending))
        require(mem.bytes_at(S, S_SIZE) == expected, 'state')
        sha = emit(reader, initial, rig, layout, off, retained, pending)
        outputs.append((''.join(str(i) for i, _ in retained), ''.join(str(i) for i, _ in pending) or '-',
                        int(drop), sha))
    return outputs


def main():
    check_manifest()
    img = x.load_image(expected=SHA)
    print('node #115', SHA, flush=True)
    rel = img.relative()
    require(rel[VTABLE+32] == RELEASE and img.blob[img.offset(RELEASE)] == 0xc3, 'static Bytes release')
    decoded = {}
    for option in '01':
        raw = WIRE + bytes([0xc2 + int(option)])
        m = decode(img, raw)
        decoded[option] = m.bytes_at(W.V.OUT, 9)
        require(decoded[option] == words(98) + bytes([int(option)]), 'EE wire')
        print(option, raw.hex(), decoded[option].hex())
    reader = checkpoint['make_reader'](img)
    initial = checkpoint['accepted'](reader, (HYPER / 'genesis-31.rmp').read_bytes())
    require(initial[0].m.heap.next < BUFFER, 'heap overlap')
    rig = Rig(img)
    cases = [(0, '', '01'), (3, '1', '01'), (3, '1', '10'), (0, '2', '10'), (1, '2', '01'),
             (0, '1234', '01100'), (3, '1234', '01100'), (2, '2341', '10011'), (3, '321', '0001')]
    rows = ['head entries decisions step erc20 ft drop checkpoint_sha256']
    for head, entries, decisions in cases:
        outputs = [scenario(reader, initial, rig, decoded, label, head, entries, decisions) for label in 'ABC']
        require(outputs[0] == outputs[1] == outputs[2], 'layout mismatch')
        for n, step in enumerate(outputs[0]):
            rows.append(' '.join(map(str, [head, entries or '-', decisions, n, *step])))
    text = '\n'.join(rows) + '\n'
    path = HERE / 'cases.txt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text)
    require(path.read_text() == text, 'fixture')
    print(len(cases), 'sequences,', len(rows)-1, 'steps each on three executors, two writer layouts')
    branch, = H.jcc_sites(img, 0x28d07fe, 0x28d0804)
    try:
        scenario(reader, initial, Rig(img, H.flip(img, branch)), decoded, 'A', 3, '1', '0')
    except ValueError as err:
        require(str(err) == 'state', 'control failure')
        print('inverting 0x28d07fe changes queue state')
    else:
        raise ValueError('missed reversal')


if __name__ == '__main__':
    main()
