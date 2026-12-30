"""RE-005 / #3912. Compare full pair-reader symbols against node #115, offline."""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
import unwind_compare_115 as uw

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__ or uw.SHA256 != DIGEST:
    raise RuntimeError('Requires #115 and assertions enabled')

# visitor: (length, key, value, typed pair reader, insert_full, drop map, direct caller, consumer)
READERS = {
    0x4ed74f0: (910, 'Address', 'NonceSetV', 0x4bbfaa0, 0x4ef04f0, 0x4e4e0f0, 0x4ab4480, 'l1-shared'),
    0x4ed87c0: (1413, 'User', 'UserCloidTracker', 0x5897f90, 0x4eee730, 0x4e4ea40, 0x49ea770, 'exchange'),
    0x4ed9090: (673, 'Oid', 'BookOrderKey', 0x5895950, 0x4eeed90, 0x4e4e6e0, 0x4923c60, 'orderbook'),
    0x4edcf20: (693, 'Oid', 'Cloid', 0x5894fb0, 0x4ef3170, 0x4e4d6a0, 0x4c08c60, 'exchange'),
    0x4ee08d0: (988, 'Address', 'NonceSetV', 0x58980a0, 0x4ef04f0, 0x4e4e0f0, 0x4ab4480, 'l1-shared'),
    0x4ee1950: (1186, 'User', 'UserData', 0x5896af0, 0x4eea060, 0x4e4eee0, 0x49438a0, 'orderbook'),
    0x4ee2410: (1127, 'User', 'FeeUserState', 0x589bfd0, 0x4ef16f0, 0x4e4ddb0, 0x4b28ef0, 'fees'),
}
ANCESTORS = {
    0x4ab4480: [0x4a92560],
    0x49ea770: [0x4be68a0],
    0x4923c60: [0x49c4280, 0x4ad3210],
    0x4c08c60: [0x489fc10],
    0x49438a0: [0x4b413c0],
    0x4b28ef0: [0x4a95b10],
}
GOT = {
    '_rjem_malloc': (0x64df480, 0x6355830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    'panic_in_cleanup': (0x64df4c0, 0x1680cab),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'handle_error': (0x64df498, 0x141e264),
    'memcpy': (0x64df508, 'memcpy'),
}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(image, addr, size):
    s, = [s for s in image.secs.values() if s['flags'] & 2 and s['type'] != 8 and
          s['address'] <= addr and addr + size <= s['address'] + s['size']]
    off = s['offset'] + addr - s['address']
    return image.data[off:off + size]


def identify(name):
    if not all(k in name for k in ('SeqMap', 'Pairs', 'Visitor9visit_seq', 'rmp_serde')):
        return
    for a, (_, key, val, *_) in READERS.items():
        if (key in name and val in name and ('SeqAccess' if a == 0x4ed74f0 else 'SeqDeserializer') in name
                and ('OrderId' if key == 'Oid' else 'RandomState') in name):
            return a


def encoded(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k != 'start'}


def expect_failure(func, *args):
    try:
        func(*args)
    except (AssertionError, ValueError):
        return
    raise RuntimeError('control accepted')

def incoming(image):
    """Direct E8/E9 hits only. Retain sites decoded from their caller's true FDE start."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = sorted(image.fdes)
    text = image.secs['.text']
    hits = defaultdict(list)
    selected = set(READERS) | set(ANCESTORS)
    for m in re.compile(rb'[\xe8\xe9]').finditer(
            image.data, text['offset'], text['offset'] + text['size'] - 4):
        pc = m.start() - text['offset'] + text['address']
        dest = pc + 5 + struct.unpack_from('<i', image.data, m.start() + 1)[0]
        if dest not in selected:
            continue
        a = starts[bisect.bisect_right(starts, pc) - 1]
        stop = image.fdes[a]['end']
        if a <= pc < stop:
            code = image.body(a, stop - a)
            if any(op[0] == pc and op[1] == 5 and op[2] in ('call', 'jmp') and op[3] == hex(dest)
                   for op in md.disasm_lite(code, a)):
                hits[dest].append(dict(caller=a, pc=pc, caller_end=stop, command=image.body(pc, 5).hex()))
    assert all(hex(a) not in image.slots.values() for a in selected)
    for a in READERS:
        assert [hit['caller'] for hit in hits[a]] == [READERS[a][6]]
    for a in ANCESTORS:
        assert sorted(hit['caller'] for hit in hits[a]) == sorted(ANCESTORS[a] * 2)
    return hits


def verify_imports(image):
    dynstr = image.secs['.dynstr']['offset']
    dynsym = image.secs['.dynsym']['offset']
    for name, key, expected, kind in [('.rela.dyn', 0x64df508, 'memcpy', 6),
                                      ('.rela.plt', 0x64ee178, '_Unwind_Resume', 7)]:
        sec = image.secs[name]
        info, = [info for p, info, add in struct.iter_unpack(
            '<QQq', image.data[sec['offset']:sec['offset'] + sec['size']]) if p == key and add == 0]
        assert info & 0xffffffff == kind
        offset = dynstr + struct.unpack_from('<I', image.data, dynsym + 24 * (info >> 32))[0]
        assert image.data[offset:image.data.index(b'\0', offset)].decode() == expected
    stub = read(image, 0x63f0a50, 6)
    assert stub[:2] == b'\xff\x25' and 0x63f0a56 + struct.unpack('<i', stub[2:])[0] == 0x64ee178
    for _, (slot, va) in GOT.items():
        if isinstance(va, int):
            assert image.slots[slot] == hex(va)


def binding(a, r):
    _, key, value, tuple_reader, insert, drop, _, _ = READERS[a]
    name, kind, addend = r['symbol'], r['kind'], r['addend']
    if kind == 2:
        assert 'anon.' in name
        assert addend in (-4, 12)
        if r['data'] == 'empty':
            return 0x649d610 + addend + 4
        assert r['data'] == 'overflow' and addend == -4 and a != 0x4ed74f0
        return 0x649cef8
    assert addend == -4
    if kind == 9:
        hit, = [slot for sym, (slot, _) in GOT.items() if sym in name]
        return hit
    if kind == 22:
        assert 'RandomState3new4KEYS' in name and key != 'Oid'
        return -0x450
    assert kind == 4
    for sym, dest in (('with_capacity_in', 0x4efeeb0), ('get_or_init_slow', 0x4e39080),
                      ('6custom', 0x48921e0), ('_Unwind_Resume', 0x63f0a50), ('HashTablejE', 0x4e51280)):
        if sym in name:
            return dest
    if 'TupleVisitor' in name:
        assert ('any_inner' if a == 0x4ed74f0 else 'visit_u8') in name and key in name and value in name
        return tuple_reader
    if 'insert_full' in name:
        assert 'IndexMap' in name and key in name and value in name
        return insert
    assert 'drop_in_place' in name
    if 'IndexMap' in name and key in name and value in name:
        return drop
    extra, dest = {0x4ed87c0: ('Cloid', 0x4e4d6a0), 0x4ee1950: ('PerpData', 0x4e4f3e0),
                   0x4ee2410: ('FeeUserState', 0x4e50ce0)}[a]
    assert extra in name
    return dest


def check_field(a, native, r):
    x = r['offset']
    displacement = struct.unpack_from('<i', native, x)[0]
    expected = binding(a, r)
    actual = displacement if r['kind'] == 22 else a + x + 4 + displacement
    assert expected == actual == r['destination'], (hex(a), r, hex(expected), hex(actual))
    if r['kind'] == 4:
        assert native[x - 1] == 0xe8
    return actual

def get_data(obj, index, symbols):
    _, kind, j, x, count = obj.syms[index]
    if kind == 3:
        assert x == 0 and j and not count
        count = obj.sh[j][5]
    if not j:
        obj, j, x, count = symbols[obj.symbol(index)]
    return obj, j, x, obj.section(j)[x:x + count]


def check_data(image, obj, index, symbols):
    obj, i, x, src = get_data(obj, index, symbols)
    kind, which, add = obj.relocations(i)[x]
    assert kind == 1 and add >= 0
    _, _, _, literal = get_data(obj, which, symbols)
    literal = literal[add:]
    if len(src) == 32:
        assert src == read(image, 0x649d610, 32) == bytes(32)
        assert image.slots[0x649d610] == '0x450150'
        assert literal[:16] == read(image, 0x450150, 16) == bytes([255]) * 16
        return 'empty'
    assert len(src) == 24 and image.slots[0x649cef8] == '0x4366e1'
    pathsize, line, column = struct.unpack_from('<QII', src, 8)
    plen, y, v = struct.unpack_from('<QII', read(image, 0x649cef8, 24), 8)
    assert pathsize <= len(literal) and (line, column) == (y, v) == (1096, 17)
    assert literal[:pathsize].endswith(b'/src/de/value.rs')
    assert read(image, 0x4366e1, plen).endswith(b'serde_core/src/de/value.rs')
    return 'overflow'


def objects(directory):
    paths = sorted(directory.glob('main.pairs.*.rcgu.o.rcgu.o'))
    assert paths
    symbols, readers, functions = {}, {}, {}
    for path in paths:
        obj = uw.Object(path.read_bytes())
        for name, kind, j, x, length in obj.syms:
            if kind == 1 and j and length and obj.text(name):
                symbols[obj.text(name)] = (obj, j, x, length)
        for names, j, x, length in obj.functions():
            for name in names:
                functions[name] = obj, j, x, length
                a = identify(name)
                if a and length >= 300:
                    assert a not in readers, name
                    readers[a] = path, obj, name, j, x, length
    return readers, symbols, functions


def control(a, raw, native, fields, frame):
    for r in fields:
        x = r['offset']
        assert raw[x:x+4] == b'\0' * 4
        check_field(a, native, r)
        mutated = bytearray(native)
        mutated[x] ^= 1
        expect_failure(check_field, a, mutated, r)
        expect_failure(check_field, a, native, dict(r, addend=r['addend'] + 1))
        expect_failure(check_field, a, native, dict(r, destination=r['destination'] + 1))
        if r['kind'] == 22:
            changed = bytearray(raw)
            changed[x - 2] ^= 1
            expect_failure(bp.compare, changed, native, fields)
    mask = {i for r in fields for i in range(r['offset'] - (3 if r['kind'] == 22 else 0), r['offset'] + 4)}
    unmasked = sorted(set(range(len(raw))) - mask)
    for x in [unmasked[0], unmasked[len(unmasked)//2], unmasked[-1]]:
        changed = bytearray(raw)
        changed[x] ^= 1
        assert not bp.compare(changed, native, fields)['relocation_qualified']
    for b in (raw[:-1], raw + b'\0'):
        expect_failure(bp.compare, b, native, fields)
    for key in ('cfa', 'lsda'):
        original = frame[key]
        assert original
        changed = dict(frame, **{key: bytes([original[0] ^ 1]) + original[1:]})
        assert uw.differences(changed, frame) == [key]


def describe_field(a, image, obj, info, symbols):
    x, (kind, index, addend) = info
    r = dict(offset=x, width=4, kind=kind, addend=addend, symbol=obj.symbol(index))
    if kind == 22:
        r['relaxation'] = 'gottpoff-ie-le'
    if kind == 2:
        r['data'] = check_data(image, obj, index, symbols)
    dest = binding(a, r)
    r['destination'] = dest
    if kind == 4 and dest != 0x63f0a50:
        r['callee_end'] = image.fdes[dest]['end']
    if kind == 9:
        r['slot_value'], = [value for slot, value in GOT.values() if slot == dest]
    return r

# The first comparison is the pair-capacity limit, not an assertion about remaining input.
PAIR_SIZE = {'NonceSetV': 56, 'UserCloidTracker': 152, 'BookOrderKey': 16,
             'Cloid': 24, 'UserData': 104, 'FeeUserState': 248}


def code_checks(a, raw, linked, fields):
    limit = (1 << 20) // PAIR_SIZE[READERS[a][2]]
    assert raw[:92].count(struct.pack('<I', limit)) >= 2
    overlap = raw.index(b'cate key')
    assert raw.index(b'duplicat') == overlap + 14
    assert raw[overlap + 14:overlap + 19] + raw[overlap:overlap + 8] == b'duplicate key'
    assert (next(f['offset'] for f in fields if f['destination'] == READERS[a][4]) <
            overlap < next(f['offset'] for f in fields if f['destination'] == 0x48921e0))
    tls = []
    for r in fields:
        if r['kind'] != 22:
            continue
        off = r['offset']
        assert bp.relaxation_bytes(raw, linked, off, 22, 'gottpoff-ie-le') == set(range(off - 3, off))
        site = slice(off - 3, off + 4)
        tls.append(dict(offset=off, original=raw[site].hex(), target=linked[site].hex(),
                        preceding_differences=[x for x in range(off - 3, off) if raw[x] != linked[x]]))
    assert len(tls) == (0 if READERS[a][1] == 'Oid' else 2)
    return dict(limit=limit, duplicate_key_offsets=[overlap + 14, overlap], tls=tls)



INSERT_PACKETS = {
    0x4ef04f0: ('RE-001-node115-l1-nonce-pairs', 0, 'records', 0),
    0x4eee730: ('RE-008-alt-exchange-book-multi', 16338, 'windows', 181),
    0x4eeed90: ('RE-001-node115-l1-oid-pairs', 0, 'records', 0),
    0x4ef3170: ('RE-001-node115-l1-oid-pairs', 939, 'records', 1),
    0x4eea060: ('RE-002-node115-indexmap-wave21-wrappers-link', 0, None, None),
    0x4ef16f0: ('RE-001-node115-l1-fee-insert', 0, 'records', 0),
}


def separate_insert(image, start):
    """Different evidence for the called symbol. Never substituted into our object."""
    name, offset, table, index = INSERT_PACKETS[start]
    directory = HERE.parent / name
    size = image.fdes[start]['end'] - start
    if table:
        file = 'bodies.bin'
        entry = json.loads((directory / 'census.json').read_bytes())[table][index]
        fields = entry['relocations']
    else:
        file = 'linked-code.bin'
        fields = []
    code = (directory / file).read_bytes()[offset:offset + size]
    outcome = bp.compare(code, image.body(start, size), fields)
    assert outcome['relocation_qualified']
    return dict(packet=name, path=file, offset=offset, length=size, body_sha256=sha(code),
                fields=len(fields), raw_equal=outcome['raw_equal_bytes'],
                fixed=outcome['equal_non_relocation_bytes'])


def callee(image, r, functions):
    """A check on independent callees, never used as credit for the caller."""
    obj, j, x, size = functions[r['symbol']]
    start = r['destination']
    actual = image.fdes[start]['end'] - start
    raw = obj.body(j, x, size)[0]
    record = dict(start=start, target_length=actual, source_length=size,
                  target_body_sha256=sha(image.body(start, actual)), source_body_sha256=sha(raw))
    if size != actual:
        record['status'] = 'length gap'
        record['separate_evidence'] = separate_insert(image, start)
        return record
    fields = []
    for pos, (kind, _, add) in sorted(obj.relocations(j).items()):
        if not x <= pos < x + size:
            continue
        field = dict(offset=pos - x, width=4, kind=kind, addend=add)
        if kind == 22:
            field['relaxation'] = 'gottpoff-ie-le'
        fields.append(field)
    result = bp.compare(raw, image.body(start, size), fields)
    record.update(status='same fixed bytes' if result['relocation_qualified'] else 'fixed-byte gap',
                  differences=result['non_relocation_difference_offsets'], raw_equal=result['raw_equal_bytes'])
    return record


def evaluate(image, hits, root):
    blob = bytearray()
    readers = []
    bundles = {mode: objects(root / mode) for mode in ('simple', 'explicit')}
    for a, (size, key, value, _, _, _, caller, component) in READERS.items():
        mode = 'simple' if a == 0x4ed74f0 else 'explicit'
        selected, symbols, functions = bundles[mode]
        path, obj, name, j, x, length = selected[a]
        frame = obj.frame(j, x)
        target = image.frame(a)
        assert image.fdes[a]['end'] == a + length == a + size
        assert frame and not uw.differences(frame, target) and frame['sites'] == target['sites']
        assert frame['filters'] == target['filters'] and frame['personality'] == 'rust_eh_personality'
        assert x == 0 and obj.sh[j][2] & 4 and obj.sh[j][5] == size
        raw = obj.section(j)
        linked = image.body(a, size)
        fields = [describe_field(a, image, obj, info, symbols) for info in sorted(obj.relocations(j).items())]
        result = bp.compare(raw, linked, fields)
        assert result['relocation_qualified'] and obj.relaxed(j, x, raw, linked)
        control(a, raw, linked, fields, frame)
        checks = code_checks(a, raw, linked, fields)
        support = {}
        for r in fields:
            if 'callee_end' in r:
                support[hex(r['destination'])] = callee(image, r, functions)
        other = bundles['explicit' if mode == 'simple' else 'simple'][0][a]
        _, alternate, _, sec, off, n = other
        alt = alternate.body(sec, off, n)[0]
        if n != size:
            status = 'length gap'
        elif raw == alt:
            status = 'identical body'
        else:
            status = 'different body'
        row = dict(start=a, end=a + size, key=key, value=value, consumer=component,
                   access='SeqAccess' if mode == 'simple' else 'SeqDeserializer', mode=mode,
                   source_offset=len(blob), source_length=length, source_body_sha256=sha(raw),
                   target_body_sha256=sha(linked), symbol=name, source_object=path.name,
                   object_sha256=sha(obj.data), object_section=j, object_offset=obj.sh[j][4] + x,
                   relocations=fields, comparison=result, checks=checks, callers=hits[a],
                   grandparents=hits[caller], fde=image.fdes[a], unwind=encoded(frame), support=support,
                   alternative=dict(length=n, body_sha256=sha(alt), status=status))
        readers.append(row)
        blob.extend(raw)
    return dict(node_sha256=DIGEST, records=readers), bytes(blob)


def candidate(records):
    base = str(HERE.relative_to(ROOT))
    out = []
    for i, row in enumerate(records):
        a = row['start']
        label = f"SeqMap<{row['key']}, {row['value']}> {row['access']} visitor ({a:#x})"
        basis = ("Full #115 .eh_frame FDE, CFI and LSDA against the whole Rust 1.95.0 STT_FUNC. "
                 "Original unlinked ELF bytes with zero-filled compiler RELAs. ")
        if row['checks']['tls']:
            basis += "Two register-preserving GOTTPOFF IE-to-LE relaxations checked at -0x450."
        else:
            basis += "Four-byte compiler operands only."
        out.append(dict(id=f'node115-i3912-seqmap-4ed-{a:x}', component='foundation',
                        label=label, target='node115', start=a, end=row['end'],
                        target_body_sha256=row['target_body_sha256'], boundary_basis=basis,
                        source_kind='reconstructed Rust SeqMap over indexmap 2.10.0 with inline hints',
                        evidence=base + '/records.json',
                        source=dict(path=base + '/bodies.bin', encoding='binary', offset=row['source_offset'],
                                    length=row['source_length'], body_sha256=row['source_body_sha256']),
                        relocations=dict(path=base + '/records.json', pointer=['records', i, 'relocations'])))
    return dict(schema_version=1, windows=out)


def render(data):
    return (json.dumps(data, sort_keys=True, indent=2) + '\n').encode()



def archive(image):
    """Replay all byte, referent and unwind checks without pyelftools, Rust or Capstone."""
    data = json.loads((HERE / 'records.json').read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334)
    assert data['node_sha256'] == DIGEST
    src = (HERE / 'bodies.bin').read_bytes()
    pos = 0
    assert [r['start'] for r in data['records']] == list(READERS)
    for r in data['records']:
        a = r['start']
        n, key, val, _, ins, _, caller, consumer = READERS[a]
        assert (r['key'], r['value'], r['consumer']) == (key, val, consumer)
        assert identify(r['symbol']) == a and r['fde'] == image.fdes[a]
        assert r['source_offset'] == pos and r['source_length'] == n
        assert r['end'] == a + n == image.fdes[a]['end']
        body = src[pos:pos + n]
        native = image.body(a, n)
        assert sha(body) == r['source_body_sha256'] and sha(native) == r['target_body_sha256']
        fields = r['relocations']
        result = bp.compare(body, native, fields)
        assert result['relocation_qualified'] and result == r['comparison']
        assert r['checks'] == code_checks(a, body, native, fields)
        frame = image.frame(a)
        observed = {k: frame[k] for k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types', 'sites', 'filters')}
        assert render(encoded(observed)) == render(r['unwind'])
        control(a, body, native, fields, frame)
        assert [s['caller'] for s in r['callers']] == [caller]
        assert sorted(s['caller'] for s in r['grandparents']) == sorted(ANCESTORS[caller] * 2)
        for entries, dest in ((r['callers'], a), (r['grandparents'], caller)):
            for s in entries:
                pc, owner = s['pc'], s['caller']
                assert image.fdes[owner]['end'] == s['caller_end'] and owner <= pc <= s['caller_end'] - 5
                code = image.body(pc, 5)
                assert code.hex() == s['command'] and code[0] == 0xe8
                assert pc + 5 + struct.unpack_from('<i', code, 1)[0] == dest
        assert set(r['support']) == {hex(f['destination']) for f in fields if 'callee_end' in f}
        for addr, support in r['support'].items():
            start = int(addr, 16)
            size = image.fdes[start]['end'] - start
            assert size == support['target_length'] and sha(image.body(start, size)) == support['target_body_sha256']
            if start == ins:
                assert support['status'] == 'length gap'
                assert support['separate_evidence'] == separate_insert(image, start)
            else:
                assert support['status'] == 'same fixed bytes'
        pos += n
    assert pos == len(src)
    return data, src


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path, nargs='?')
    parser.add_argument('--second', type=Path)
    parser.add_argument('--save', action='store_true')
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args()
    image = uw.load_target()
    verify_imports(image)
    if args.build:
        hits = incoming(image)
        data, raw = evaluate(image, hits, args.build)
    else:
        assert not args.second and not args.save
        data, raw = archive(image)
    if args.second:
        assert args.build.resolve() != args.second.resolve()
        other, src = evaluate(image, hits, args.second)
        assert raw == src and data == other
        print('Independent build agrees on selected objects, symbols, unwind, fields and bodies')
    for file, content in [('records.json', render(data)), ('bodies.bin', raw)]:
        if args.save:
            (HERE / file).write_bytes(content)
        else:
            assert (HERE / file).read_bytes() == content, file
    if args.candidate:
        args.candidate.write_bytes(render(candidate(data['records'])))
    total = Counter()
    for r in data['records']:
        t = r['comparison']
        fields = r['relocations']
        tls = r['checks']['tls']
        delta = sum(len(s['preceding_differences']) for s in tls)
        total.update(raw=t['raw_equal_bytes'], bytes=t['bytes'], fixed=t['non_relocation_bytes'],
                     rela=len(fields), tls=len(tls), opcode_changes=delta)
        print(hex(r['start']), r['mode'], 'length', t['bytes'], 'raw', t['raw_equal_bytes'],
              'fixed', t['non_relocation_bytes'], 'rela', len(fields), 'tls', len(tls),
              'changed opcode/modrm bytes', delta, 'CFI and LSDA agree')
    print('Totals', dict(total))


if __name__ == '__main__':
    main()
