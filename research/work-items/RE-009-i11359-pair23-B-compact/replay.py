"""Recover six compact PerpDex map traversals and compare slot 1 on #115.

The artifact is read as an ELF. All visitor steps are interpreted by x86_115.
The fixture and its expected reduction bytes are independent of the Rust reader.
"""
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT / 'research/work-items'
A = runpy.run_path(str(WORK / 'RE-009-node115-delayed-shared-actions/replay.py'))
X, P, E, R = (A[x] for x in ('X', 'P', 'E', 'R'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
from abci_hash_slots_115 import bind

# Logical map, descriptor and iterator. Recovered strides and node offsets
# are checked independently. Paths are relative to one 512-byte vector item.
MAPS = [
    ('series',     312, 0x648cf68, 0x3c5b330, 0x37c4880, 32, 8),
    ('left',       416, 0x646f330, 0x3c6b9c0, 0x37c3db0, 56, 24),
    ('right',      448, 0x646f358, 0x3c4fb40, 0x37c3db0, 56, 24),
    ('left_inner',   0, 0x6478010, 0x3c4e870, 0x37c78d0, 112, 8),
    ('right_inner',  0, 0x6476dc8, 0x3c55cd0, 0x37c9e40, 96, 8),
    ('names',      480, 0x6484a38, 0x3c50a40, 0x37c76a0, 120, 8),
]
# FDE starts reached by the collector across all 64 layouts.
METHODS = {
    0x14193f0, 0x14196d0, 0x1419900, 0x14199b0, 0x1419d40, 0x141a020, 0x141a8c0, 0x141ad30,
    0x141b1e0, 0x141b3b0, 0x141b3c0, 0x141b600, 0x141b610, 0x141b9b0, 0x150d560, 0x150d5b0,
    0x1603eb0, 0x1603ec0, 0x37c29d0, 0x37c3db0, 0x37c4880, 0x37c76a0, 0x37c78d0, 0x37c9e40,
    0x3916020, 0x3916030, 0x3916040, 0x3916050, 0x3917cc0, 0x391b780, 0x391b7f0, 0x392b710,
    0x392b7a0, 0x392b810, 0x392b870, 0x392c9c0, 0x392ca30, 0x3b83430, 0x3b83660, 0x3b84cf0,
    0x3c4d910, 0x3c4e870, 0x3c4fb40, 0x3c50a40, 0x3c55cd0, 0x3c5b330, 0x3c6b9c0, 0x3d1e680,
    0x3d5e820, 0x3d5e950, 0x3d66de0, 0x3d681f0, 0x3d689f0, 0x3d6a3f0, 0x3d6ac00, 0x3f46fb0,
    0x3f47000, 0x3f7a7f0, 0x3f7a840, 0x41ad060, 0x41ad070, 0x41ad3c0, 0x41ad9a0, 0x41adc70,
    0x41ae280, 0x41ae3e0, 0x41c70d0, 0x41d6980, 0x41f7be0, 0x41f8050, 0x43025f0, 0x4305cf0,
    0x4305d40, 0x4307160, 0x43071c0, 0x4307630, 0x44e8cb0, 0x44e8d30, 0x45070a0, 0x450f8a0,
    0x45125e0, 0x4512910, 0x4513270, 0x45138f0, 0x46a0fb0, 0x46a1070, 0x46a4b90, 0x46f5440,
    0x46f5490,
}
TAG = 1 << 63
START = X.HEAP_BASE + 0x4000
DEST = P.V.SCRATCH

def q(*words):
    return struct.pack('<'+'Q'*len(words), *words)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fit_maps(image):
    found = {}
    for name, _, desc, visitor, iterator, stride, value_at in MAPS:
        assert image.relative()[desc+24] == visitor
        emu = E.Emulator(image, visitor, P.THREE_LIST_RUNNER, iterator, True)
        layout = E.iterator_layout(image, iterator)
        fit = E.slot_map(emu, layout)
        assert layout['len'] == layout['parent_idx'] + 2
        assert fit['value_size'] + value_at == stride
        assert (fit['key_size']+7)//8*8 == value_at
        found[name] = layout, fit, stride, value_at
    return found


def fixture(layouts, trees):
    data = {}
    def allocate(b):
        assert 0 < len(b) <= 0x1000
        addr = START + (len(data) + 1) * 0x1000
        assert addr + len(b) <= E.ARENA
        data[addr] = b
        return addr

    def vec(b, n):
        return q(n, allocate(b) if n else 8, n)

    def string(s):
        return vec(s, len(s))

    def clock(i):
        return struct.pack('<III', (2025 << 13) + (33 << 4), i*5, i*9)

    def record(name, i):
        # Each nonempty inner map lives on the separator of its outer map.
        if name == 'series':
            return vec(q(i, 100+i), 2)
        if name in ('left', 'right'):
            return make_map(name+'_inner') if i == 5 else q(0, 8, 0, 0)
        if name == 'names':
            note = string(b'opt') if i % 2 else q(TAG, 0, 0)
            tags = vec(string(b'tag'), 1) if i == 5 else vec(b'', 0)
            return (string(f'dex-{i}'.encode()) + string(b'B') + tags
                    + note + clock(i) + bytes(4))
        address = bytes([i+1])*20
        details = q(i+1, i+2, i+3, (i+4) if i % 2 else 0) + bytes([1, 0, i % 2])+bytes(5)
        if name == 'left_inner':
            return details + q(10+i, 20+i, 30+i, 40+i) + clock(i) + address
        assert name == 'right_inner'
        return q(i+65, i%2) + details + q(i+23) + address + bytes(4)

    def make_map(name):
        lay, fit, stride, value_at = layouts[name]
        size = fit['key_size']
        entries = [(q(i+300) if size == 8 else bytes([i+13])*20, record(name, i))
                   for i in range(11)]
        assert all(len(k) == size and len(v) == fit['value_size'] for k, v in entries)
        if name not in trees:
            # Head 8 of a 12-entry ring, with slot 7 unused.
            ring = bytearray([0xA5]) * (stride * 12)
            for i, (k, v) in enumerate(entries):
                off = ((8+i) % 12) * stride
                ring[off:off+size] = k
                ring[off+value_at:off+stride] = v
            return q(12, allocate(ring), 8, 11)

        # First five leaf rows, one root separator and five right leaf rows.
        root = bytearray([0xA5]) * (lay['edges']+12*8)
        parent = allocate(root)
        for child, rows in enumerate((entries[:5], entries[6:], entries[5:6])):
            is_root = child == 2
            b = root if is_root else bytearray([0xA5]) * lay['edges']
            if not is_root:
                struct.pack_into('<Q', root, lay['edges']+child*8, allocate(b))
            struct.pack_into('<Q', b, lay['parent'], 0 if is_root else parent)
            struct.pack_into('<HH', b, lay['parent_idx'], 0 if is_root else child, len(rows))
            for i, (k, v) in enumerate(rows):
                key = fit['key_offset'] + size*i
                val = fit['value_offset'] + len(v)*i
                b[key:key+size], b[val:val+len(v)] = k, v
        return q(TAG, parent, 1, 11)

    dex = bytearray(512)
    for name, off, *_ in MAPS:
        if off:
            dex[off:off+32] = make_map(name)
    return vec(dex, 1), data


def collect(col, header, data):
    m = col.m
    m.seen.clear()
    m.step_limit = 2_000_000
    assert not METHODS & (m.slots.keys() | m.calls.keys())
    col._fresh([(START, header), *data.items()])
    assert col._real(0x41f7be0, {X.RDI: DEST}, METHODS) == DEST & 255
    assert col._real(0x4307630, {X.RDI: START, X.RSI: DEST}, METHODS) == P.V.OK
    tree, retained = col.read_tree(DEST)
    assert not col.leaks(retained)
    return tree


def instructions(image, head):
    start, end = image.exact_fde(head)
    offset = image.offset(start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(image.blob[offset:offset+end-start], start))
    assert ins[-1].address + ins[-1].size == end
    return ins


def rip_ref(inst):
    for op in inst.operands:
        if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return inst.address + inst.size + op.mem.disp


def raw(inst):
    ref = rip_ref(inst)
    target = f' -> {ref:#x}' if ref else ''
    print(f'{inst.address:#x} {inst.bytes.hex()} {inst.mnemonic} {inst.op_str}{target}'.rstrip())


def xrefs(image):
    # Verify that the RIP-relative descriptors reached from slot 1
    # hold the stated visitors. All addresses here are ELF VAs.
    rel = image.relative()
    chain = [
        (0x3d689f0, 0x647a1f0, 0x43071c0, 0x3d68a86),
        (0x43071c0, 0x64849e8, 0x44e8d30, 0x43071db),
        (0x43071c0, 0x6484a10, 0x392b710, 0x43071f0),
        (0x43071c0, 0x6484a38, 0x3c50a40, 0x4307208),
        (0x44e8d30, 0x648cf68, 0x3c5b330, 0x44e8d3a),
        (0x392b710, 0x646f330, 0x3c6b9c0, 0x392b728),
        (0x392b710, 0x646f358, 0x3c4fb40, 0x392b73d),
        (0x3c6b9c0, 0x6478010, 0x3c4e870, 0x3c6bbe2),
        (0x3c4fb40, 0x6476dc8, 0x3c55cd0, 0x3c4fd62),
    ]
    thunk = instructions(image, 0x4307630)[0]
    assert (thunk.mnemonic, thunk.op_str) == ('jmp', '0x3d689f0')
    raw(thunk)
    for source, descriptor, method, site in chain:
        ins = instructions(image, source)
        link, = [i for i in ins if rip_ref(i) == descriptor]
        addr, = [i for i in ins if i.address == site]
        assert rel[descriptor+24] == method
        raw(addr)
        raw(link)
        print(f'RELATIVE {descriptor+24:#x} -> {method:#x}, create {rel[descriptor+32]:#x}')
    assert rel[0x64df830] == 0x1680c10


def check_pairs(emu, tree, fit, n):
    got = emu.run((TAG, tree.root, tree.height, n), tree.images())
    pairs = [(k, v) for (k, _), (v, _) in zip(got['keys'], got['values'])]
    assert pairs == E.expected_pairs(fit, tree.order[:n])
    return got


def probe_maps(image, layouts):
    # Visit actual pointer lists without interpreting application values.
    # Hand-off target 0x41adc70 is hooked only for this probe.
    shapes = [1, 11, [5, 5], [5, 11, 6], [[5]*6, [6]*6]]
    printed = set()
    for name, _, desc, visitor, it, stride, value_at in MAPS:
        layout, fit, _, _ = layouts[name]
        assert P.THREE_LIST_RUNNER == 0x41adc70
        emu = E.Emulator(image, visitor, P.THREE_LIST_RUNNER, it, True)
        print('map', name, 'descriptor', hex(desc), 'visitor', hex(visitor), 'iterator', hex(it))
        print(' '.join(f'{k}={v:#x}' for k, v in {**layout, **fit}.items()))
        ins = instructions(image, visitor)
        for target in (it, P.THREE_LIST_RUNNER):
            call, = [i for i in ins if i.mnemonic == 'call' and i.op_str == hex(target)]
            raw(call)
        if it not in printed:
            # Ascent, key/value address formation and panic calls.
            block = instructions(image, it)
            asc, = [j for j, i in enumerate(block)
                    if i.mnemonic == 'cmp' and 'word ptr [' in i.op_str and
                    f'+ {layout["len"]:#x}]' in i.op_str]
            done = max(j for j, i in enumerate(block) if i.mnemonic == 'ret')
            descent = next(i for i in block if i.mnemonic == 'mov'
                           and f'+ {layout["edges"]:#x}]' in i.op_str)
            raw(descent)
            for j, i in enumerate(block):
                if (asc-7 <= j <= asc+2 or done-10 <= j <= done or
                        rip_ref(i) == 0x64df830):
                    raw(i)
            printed.add(it)
        zero = emu.run((TAG, 0, 0, 0))
        assert zero['keys'] == zero['values'] == [] and zero['extra'][0][2] == 0
        assert emu.run((TAG, E.MASK, E.MASK, 0)) == zero
        ring, capture = E.ring_order(emu, stride, value_at, 12, 8, 11)
        assert ring == list(range(8, 12)) + list(range(7))
        kd, vd = capture['keys'][0][1], capture['values'][0][1]
        assert (kd in map(rip_ref, ins) and vd in map(rip_ref, ins))
        print('descriptors', hex(kd), hex(vd), 'ring', ring)
        for shape in shapes:
            tree = E.Tree(shape, layout)
            got = check_pairs(emu, tree, fit, tree.size)
            assert all(d == kd for _, d in got['keys'])
            assert all(d == vd for _, d in got['values'])
            print('height', tree.height, 'pairs', tree.size, 'ok')
        # Damaged synthetic headers. These are not decoded wire inputs.
        tree = E.Tree([5, 5], layout)
        for n in (0, 1, 10):
            check_pairs(emu, tree, fit, n)
        null = emu.run((TAG, 0, 0, 1))
        assert null['keys'] == null['values'] == [] and null['extra'][0][2] == 1
        emu.m.seen.clear()
        try:
            check_pairs(emu, tree, fit, 12)
        except E.Stop as stop:
            assert str(stop) == 'iterator panic 0x1680c10'
            reached, = [i for i in instructions(image, it)
                        if i.address in emu.m.seen and rip_ref(i) == 0x64df830]
        else:
            raise AssertionError('excess count missed the panic hook')
        print('zero=(0,0) inactive_words_ones=equal null_nonempty=(0,1) prefixes=0,1,10 excess=12 panic target=0x1680c10')
        raw(reached)


def duplicate_checks(col, layouts, header, data, first):
    # Give the right leaf the same first key as the left. Apart from one
    # key stream, the interpreted collector must preserve the entire tree.
    paths = {
        'series': (0, 1, 0, 0), 'left': (0, 2, 1, 0), 'right': (0, 2, 2, 0),
        'left_inner': (0, 2, 1, 1, 0), 'right_inner': (0, 2, 2, 1, 0),
        'names': (0, 3, 0),
    }
    dex = struct.unpack_from('<Q', header, 8)[0]
    roots = {}
    results = set()
    for name, offset, *_ in MAPS:
        owner = dex if offset else roots[name.split('_')[0]]
        root = roots[name] = struct.unpack_from('<Q', data[owner], offset + 8)[0]
        layout, fit, _, _ = layouts[name]
        l, r = struct.unpack_from('<QQ', data[root], layout['edges'])
        span = slice(fit['key_offset'], fit['key_offset'] + fit['key_size'])
        changed = bytearray(data[r])
        changed[span] = data[l][span]
        mutated = collect(col, header, {**data, r: changed})
        stream = mutated
        for i in paths[name]:
            stream = stream[i]
        size = fit['key_size']
        assert len(stream) == 11 * size
        assert stream[:size] == stream[6*size:7*size] == data[l][span]
        digest = R.digest_lines(mutated)[1]
        results.add(digest)
        stream[6*size:7*size] = data[r][span]
        assert mutated == first
        print('duplicate', name, 'writer success, only key changed', paths[name], digest)
    assert len(results) == len(MAPS) and R.digest_lines(first)[1] not in results


def slot_fixture(header, data, encoded, digest):
    rows = [('header', header.hex())]
    rows.extend((ptr, b.hex()) for ptr, b in data.items())
    rows.extend([('encoding', encoded), ('digest', digest)])
    result = ''.join(f'{label}\t{value}\n' for label, value in rows).encode()
    assert result == (HERE/'slot1.tsv').read_bytes()
    print('slot1.tsv', sha(result), len(data), 'allocations', len(encoded)//2, 'bytes', digest)


def project(encoded, digest, empty):
    base = WORK / 'RE-009-node115-complete-compact-roots/oracle.json'
    sealed = json.loads(base.read_bytes())
    assert sealed['sha256'] == SHA and len(sealed['slots']) == 59
    assert list(R.digest_lines(empty)) == sealed['slots'][1]
    print('sealed oracle', sha(base.read_bytes()))

    def fold(rows):
        # The 59 indices are all one-byte MessagePack integers.
        raw = b'\xdc\x00\x3b' + b''.join(bytes((0x92, i))+bytes.fromhex(h)
                                      for i, (h, _) in enumerate(rows))
        return len(raw), R.BASE.blake3(raw).hex()

    baseline = fold(sealed['slots'])
    assert baseline[1] == sealed['roots']['sealed']
    sealed['slots'][1] = encoded, digest
    full = fold(sealed['slots'])
    assert full[1]+'\n' == (HERE / 'sealed-root.txt').read_text()
    print('synthetic baseline', *baseline)
    print('synthetic populated slot 1', *full)


def run():
    image = X.load_image(X.BINARY, SHA)
    slot = bind(image.blob)['slots'][1]
    assert (slot['box_field'], slot['vtable'], slot['method_0'], slot['method_1']) == (
        '0x3ac0', '0x64a8188', '0x4307630', '0x41f7be0')
    print('RE-009-i11359-pair23-B-compact node #115', SHA)
    print(slot)
    xrefs(image)
    layouts = fit_maps(image)
    probe_maps(image, layouts)
    X.HEAP_SIZE = 8 << 20
    E.NODES = X.HEAP_BASE+X.HEAP_SIZE
    col = P.PCollector(image)
    empty = collect(col, bytes(24), {})
    heads = set()
    for mask in range(64):
        trees = {name for i, name in enumerate(layouts) if mask & (1 << i)}
        header, data = fixture(layouts, trees)
        current = collect(col, header, data)
        assert all(v in col.m.seen for _, _, _, v, *_ in MAPS)
        for it in {row[4] for row in MAPS}:
            expected = any(row[4] == it and row[0] in trees for row in MAPS)
            assert (it in col.m.seen) == expected
        heads |= col.m.seen & image.fde_ends.keys()
        if mask == 0:
            first = current
        assert current == first, mask
        print(f'mask {mask:02x} allocations {len(data)} exact')
    assert heads == METHODS
    encoded, digest = R.digest_lines(first)
    slot_fixture(header, data, encoded, digest)
    duplicate_checks(col, layouts, header, data, first)
    project(encoded, digest, empty)
    print('FDEs reached across 64 layout cases', len(heads))
    for head in sorted(heads):
        lo, hi = image.exact_fde(head)
        off = image.offset(lo)
        print(f'{lo:#x} {hi:#x} {sha(image.blob[off:off+hi-lo])}')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    run()
