"""RE-005 #3912. Buffered oracle price pairs."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-oracle-pairs-5002b10'
WINDOW_PREFIX = 'node115-aw-oracle-pairs-5002b10'
J = runpy.run_path('research/work-items/RE-005-json-fields-506f7b0/census.py')
R, N = J['R'], J['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta



VA, END = 0x5002b10, 0x50031db
ALLOC, ERROR, RAW, PANIC = 0x64df480, 0x64df490, 0x64df498, 0x64df4c0
GROW, FREE = 0x64e5f90, 0x64df4a0
TREE, STRING, RESUME = 0x5137a30, 0x4fe6680, 0x63f0a50
DROP, SECOND, SEQ = 0x5b20290, 0x50f0be0, 0x50f2430
WRAP, KEY, VALUE = 0x91b781, 0x459578, 0x928ee8
LITERALS = {WRAP: 'Unvalidated', KEY: 'PerpCoin', VALUE: 'DecimalString'}
SLOTS = {ALLOC: 0x6355830, ERROR: 0x141e251, RAW: 0x141e264, PANIC: 0x1680cab,
         GROW: 0x43bbb80, FREE: 0x635de30}
ROLES = {ALLOC: '_rjem_malloc', ERROR: 'handle_alloc_error', RAW: 'handle_error', PANIC: 'panic_in_cleanup',
         GROW: 'grow_one', FREE: '_rjem_sdallocx', TREE: 'Iterator$GT$4next', STRING: 'serialize_newtype_struct',
         RESUME: '_Unwind_Resume', DROP: 'content..Content', SECOND: 'content..Content', SEQ: 'serde_json..error..Error'}
FIELDS = {VA: [RAW, ALLOC, RAW, ALLOC, WRAP, TREE, KEY, STRING, VALUE, STRING, GROW, GROW,
               DROP, FREE, DROP, FREE, ERROR, ERROR, RAW, SECOND, PANIC, SECOND, PANIC,
               DROP, FREE, RESUME, PANIC, DROP, FREE, PANIC, SECOND, PANIC, SECOND, SEQ, SEQ,
               RESUME, PANIC, PANIC, PANIC]}


def driver(root):
    fs = J['BASE']['extract'](root)
    name, = [n for n in fs if 'Serializer11collect_seq' in n]
    return fs, name


def caller(im, va):
    assert va == VA and im.ends[va] == END
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    chain = []
    for parent, end, site, dest in [(0x519e560, 0x519e90f, 0x519e5f9, 0x50a6610),
                                    (0x50a6610, 0x50a67aa, 0x50a6634, 0x4fe4390),
                                    (0x4fe4390, 0x4fe44eb, 0x4fe446c, VA)]:
        ops = list(md.disasm_lite(im.body(parent), parent))
        assert ops[-1][0]+ops[-1][1] == im.ends[parent] == end
        assert (site, 5, 'call', hex(dest)) in ops and im.operand(site, 1) == dest
        chain.append(dict(parent=parent, end=end, call=site, destination=dest))
    assert im.operand(0x519e5e7, 3) == 0x91e6de and im.at(0x91e6de, 9) == b'oraclePxs'
    ops = list(md.disasm_lite(im.body(VA), VA))
    assert [a-VA for a, _, op, arg in ops if op == 'call' and arg == 'r12'] == [0x211, 0x25d, 0x31c]
    return dict(chain=chain, key='oraclePxs', key_va=0x91e6de, key_call=im.at(0x519e5e7, 23).hex())


def constants(path, names):
    result = {}
    for file in path.parent.glob('alt_action_harness-*.o'):
        if file.read_bytes()[:4] != b'\x7fELF':
            continue
        with file.open('rb') as h:
            obj = ELFFile(h)
            syms = obj.get_section_by_name('.symtab')
            for name in names:
                for sym in syms.get_symbol_by_name(name) or ():
                    if isinstance(sym['st_shndx'], int):
                        sec = obj.get_section(sym['st_shndx'])
                        off = sym['st_value']
                        assert name not in result
                        result[name] = sec.data()[off:off+sym['st_size']]
    assert result.keys() == names
    return result


def measure(im, rel, fs, va, name, obj):
    _, code, refs = fs[name]
    fields = N['operands'](obj, name)
    masks = [m for m, _ in refs]
    assert masks == [m for m, _ in fields]
    stats = compare(code, im.body(va), masks)
    assert stats['relocation_qualified']
    literals = constants(fs[name][0], {v for m, (_, v) in refs if m['kind'] == 2})
    edges = []
    for (m, (k, v)), (_, sym), dest in zip(refs, fields, FIELDS[va], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in ROLES else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)

        if kind == 2:
            assert k == 'symbol' and sym.name == v
            literal = LITERALS[dest]
            assert literals[v] == im.at(dest, len(literal)) == literal.encode()
            edge['literal'] = literal
            continue
        assert k == 'symbol' and ROLES[dest] in v
        edge['symbol'] = R.short(v)
        if kind == 9:
            assert rel[dest] == SLOTS[dest]
            if off == 0x118:
                assert code[off-3:off] == bytes.fromhex('4c8b25')
            else:
                assert code[off-2:off] == bytes.fromhex('ff15')
            edge['pointee'] = dest = rel[dest]
        else:
            assert code[off-1] == 0xe8
        if v not in fs:
            assert dest in (SLOTS[FREE], SLOTS[ALLOC], RESUME)
            continue
        _, child, child_refs = fs[v]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in child_refs])['relocation_qualified']
        edge.update(local_sha256=digest(child), local_size=len(child), target_size=len(target), qualified=ok)
        assert ok
    return dict(start=va, end=im.ends[va], symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(va)), comparison=stats, relocations=masks, edges=edges,
                caller=caller(im, va), source_offset=0)


def mutations(im, row, code):
    va = row['start']
    target = im.body(va)

    def accepted(b):
        return (len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified']
                and all(va+off+4+struct.unpack_from('<i', b, off)[0] == dest
                        for off, dest in zip([m['offset'] for m in row['relocations']], FIELDS[va], strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(target)):
        b = bytearray(target)
        b[i] ^= 1
        assert not accepted(b)


def growth(im, rel, row, fs, name, frames):
    # Select by the two collector calls, not by searching for a matching size.
    calls = [v for edge, (_, (_, v)) in zip(row['edges'], fs[name][2], strict=True)
             if edge['destination'] == GROW]
    assert len(calls) == 2 and calls[0] == calls[1]
    start = rel[GROW]
    assert start == SLOTS[GROW] and len(im.body(start)) == 100
    args = im.at(start+38, 15)
    assert args == bytes.fromhex('41b80800000041b9400000004c89f1')
    finish = 0x43bd550
    grow_name = calls[0]
    finish_name = fs[grow_name][2][0][1][1]
    assert 'finish_grow' in finish_name
    layout = [
        (start, grow_name, [(54, 4, finish, None, 'finish_grow'),
                            (96, 9, RAW, SLOTS[RAW], 'handle_error')]),
        (finish, finish_name, [(111, 9, 0x64df580, 0x635a790, '_rjem_rallocx'),
                               (125, 9, 0x64df588, 0x635a7a0, '_rjem_realloc'),
                               (168, 9, 0x64df590, 0x63577f0, '_rjem_mallocx'),
                               (179, 9, ALLOC, SLOTS[ALLOC], '_rjem_malloc')]),
    ]
    result = []
    for va, symbol, fields in layout:
        path, code, refs = fs[symbol]
        target = im.body(va)
        assert len(target) == len(code) == (100 if va == start else 233)
        masks = [m for m, _ in refs]
        stats = compare(code, target, masks)
        assert stats['relocation_qualified']
        for (off, kind, addr, pointee, role), (m, (tag, v)) in zip(fields, refs, strict=True):
            assert m == dict(offset=off, width=4, kind=kind, addend=-4)
            assert tag == 'symbol' and role in v and code[off:off+4] == bytes(4)
            assert va + off + 4 + struct.unpack_from('<i', target, off)[0] == addr
            if kind == 9:
                assert target[off-2:off] == b'\xff\x15' and rel[addr] == pointee
            else:
                assert target[off-1] == 0xe8
        if frames:
            # A fixed-byte mutation must break the comparison. For a displacement
            # mutation, the decoded destination must differ even when masked.
            for i in range(len(target)):
                bad = bytearray(target)
                bad[i] ^= 1
                assert not compare(code, bad, masks)['relocation_qualified'] or any(
                    va + off + 4 + struct.unpack_from('<i', bad, off)[0] != addr
                    for off, _, addr, _, _ in fields)
            print('Growth dependency', hex(va), len(code), stats['raw_equal_bytes'],
                  'raw', stats['non_relocation_bytes'], 'fixed', digest(code))
            J['BASE']['unwind'](im, path, symbol, va)
        result.append(dict(start=va, end=im.ends[va], source_hex=code.hex(),
                           target_body_sha256=digest(target), comparison=stats,
                           relocations=masks, destinations=fields))
    return result


def witnesses(im):

    windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for dest in (STRING, TREE, 0x4fe4390, DROP, SECOND, SLOTS[GROW], 0x43bd550, SLOTS[RAW]):
        w = windows[dest]
        src = w['source']
        target = im.body(dest)
        data = (ROOT/src['path']).read_bytes()
        if src['encoding'] == 'hex':
            data = bytes.fromhex(data.decode())
        start = src.get('offset', 0)
        code = data[start:start+len(target)]
        assert w['end'] == im.ends[dest] and digest(code) == src['body_sha256']
        if w.get('relocations'):
            ref = w['relocations']
            fields = json.loads((ROOT/ref['path']).read_bytes())
            for step in ref['pointer']:
                fields = fields[step]
            assert compare(code, target, fields)['relocation_qualified']
        else:
            assert code == target
        print('independent witness', w['id'], len(code), digest(code))



def collect(root, im, rel, frames):
    fs, name = driver(root)
    path, code, _ = fs[name]
    with path.open('rb') as stream:
        row = measure(im, rel, fs, VA, name, ELFFile(stream))
    if frames:
        print(row['caller'])
        c = row['comparison']
        print(hex(VA), hex(END), len(code), 'bytes', c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')

        seen = set()
        for edge in row['edges']:
            dest = edge['destination']
            if 'local_size' in edge and dest not in seen:
                seen.add(dest)
                print(hex(dest), edge['symbol'], edge['local_size'], edge['target_size'],
                      'qualified', edge['qualified'])
        mutations(im, row, code)
        J['BASE']['unwind'](im, path, name, VA)
        witnesses(im)
    row['growth'] = growth(im, rel, row, fs, name, frames)
    return row, code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=4, help='first repeat control specialized')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    assert len({p.resolve() for p in args.builds}) == 4
    first, repeat, control, specialized = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    row, data = collect(first, im, rel, True)
    assert (row, data) == collect(repeat, im, rel, False)
    print('Two builds agree. Per-byte flips in text and both length mutations rejected.')
    fs, name = driver(control)
    _, alt, refs = fs[name]


    control_stats = compare(alt, im.body(VA), [m for m, _ in refs])
    assert len(alt) == len(data) and not control_stats['relocation_qualified']
    offsets = control_stats['non_relocation_difference_offsets']
    assert offsets[0] == 459 and 978 in offsets
    print('Local grow control', len(alt), digest(alt), len(offsets), 'fixed differences', offsets[:10])
    fs, name = driver(specialized)
    _, alt, refs = fs[name]
    assert alt == data
    sites = [v for (_, (_, v)), dest in zip(refs, FIELDS[VA], strict=True) if dest == GROW]
    assert len(sites) == 2 and sites[0] == sites[1]
    _, shorter, _ = fs[sites[0]]
    assert len(shorter) == 88
    print('Single-layout control', len(alt), digest(alt), 'grow_one', len(shorter), digest(shorter))
    doc = dict(target_sha256=R.SHA, records=[row])
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] == [(VA, END)], 'scope')
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        label = 'oraclePxs buffered price pair sequence'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, payload call sites with key and complete STT_FUNC',
                            source_kind='serde 1.0.229, serde_json 1.0.154 error type, independent Rust probe',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        length=row['end']-va, body_sha256=row['source_body_sha256']),
                            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
