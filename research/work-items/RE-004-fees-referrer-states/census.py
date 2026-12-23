"""RE-004 #3913. Full #115 referrer_states field writer and iterator control."""
import json
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-referrer-states'
base = runpy.run_path(str(HERE.parent/'RE-004-fees-users-map/census.py'))
seq, row, old, prior, lib, target, fields = (base[k] for k in
    ('seq', 'row', 'old', 'prior', 'lib', 'target', 'fields'))
VA, N = 0x414f2d0, 2271
WINDOW_PREFIX = 'node115-fees-referrer-states-'
LABELS = [VA]
codes = runpy.run_path(str(HERE.parent/'RE-004-fees-referral-codes/census.py'))
GOT = seq['GOT']
EDGES = {k: seq['EDGES'][k][1] for k in (
    'arr/ref', 'arr/vec', 'uint/ref', 'uint/vec', 'key/ref', 'key/vec',
    'tuple/ref', 'tuple/vec', 'reserve', 'end', 'location', '_Unwind_Resume')}
EDGES.update({'tree': 0x37c4200, 'row/vec': 0x3c1f7c0, 'row/ref': 0x3c1fd80,
              'eq': 0x3d246e0, 'drop': 0x452c110})


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    assert (rec['start'], rec['end']) == (VA, VA+N) and rec['result']['relocation_qualified']
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path + '/bodies.bin', path + '/census.json'
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
             dependency='vendored-crates', label='rmp-serde referrer_states L1Map sequence',
             start=VA, end=VA+N, target_body_sha256=rec['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0, inlined size hints',
             boundary_basis='Full #115 FDE, referrer_states field call and post-ThinLTO collect_seq STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def caller(img, fs):
    parent, key, site = 0x3c13960, 0x3c1450c, 0x3c145c5
    assert target.callers(img, fs, VA) == [parent]
    ins = {i.address: i for i in prior['instructions'](img, fs, parent)}
    literal = key+7+ins[key].disp
    assert img.read(literal, 15) == b'referrer_states' and ins[key+7].op_str == 'edx, 0xf'
    assert ins[0x3c1452a].op_str == 'rsi, [r15 + 0x8d0]'
    assert ins[0x3c14581].op_str == 'r8d, 2' and ins[0x3c145bd].op_str == 'rdx, [rsp + 8]'
    for pc, dest in [(0x3c1451b, 0x41c6110), (0x3c14568, 0x4561cb0), (site, VA)]:
        assert ins[pc].mnemonic == 'call' and ins[pc].operands[0].imm == dest
    return dict(frame=fs.range_of(parent), key=key, literal=literal, site=site,
                setup=img.read(key, site+5-key).hex())


def objects(run):
    defs = {}
    for path in sorted((WORK/run).glob('user.user.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                assert sym.name not in defs
                defs[sym.name] = elf, sym, elf.get_section(sym['st_shndx'])
    obj, = [o for name, o in defs.items() if all(s in name for s in
            ('14FallibleWriter', '11collect_seq', '4maps4Iter', '8Referrer', '4User'))]
    return obj, defs


def row_fields(obj, borrowed, img):
    keys = {b'c': 0x7b9af8, b'n': 0x7b9b11, b's': 0x7b9b41, b'b': 0x7b9b3b, b'n_per_bucket': 0x7b9de2}
    mode = '/ref' if borrowed else '/vec'
    symbols = {
        'write_str': 0x41c6110 if borrowed else 0x41c6610,
        'write_map_len': 0x3d4f6d0 if borrowed else 0x3d4f9a0,
        'write_array_len': EDGES['arr'+mode], 'write_uint': EDGES['uint'+mode],
        'collect_seq': 0x4191f60 if borrowed else 0x4164080,
        'PartialEq': EDGES['eq'], 'drop_in_place': EDGES['drop'],
        'do_reserve_and_handle': EDGES['reserve'], 'panic_in_cleanup': GOT['panic_in_cleanup'],
        '_Unwind_Resume': EDGES['_Unwind_Resume'],
    }
    rels = []
    for f, sec in fields(obj):
        if f['kind'] == 2:
            data = sec.data()
            dest = keys[data]
            assert img.read(dest, len(data)) == data
            f['data_hex'] = data.hex()
        else:
            dest, = [d for name, d in symbols.items() if name in f['symbol']]
        rels.append(dict(**f, symbol_va=dest))
    return rels


def helper(label, obj, img, fs, dyn):
    if label in ('arr/ref', 'key/ref', 'key/vec', 'reserve', 'end', 'tuple/ref', 'tuple/vec'):
        assert EDGES[label] == codes['EDGES'][label]
        return codes['helper'](label, obj, img, fs, dyn)
    v = EDGES[label]
    frame = fs.range_of(v)
    src = obj[2].data()
    dst = img.read(v, frame['end']-v)
    item = dict(label=label, start=v, object_size=len(src), target_size=len(dst))
    if label in ('tree', 'eq', 'drop', 'uint/vec', 'uint/ref'):
        assert len(src) != len(dst)
        return dict(**item, extent=frame, symbol=obj[1].name, **row['hashes'](src, dst),
                    source_hex=src.hex(), target_hex=dst.hex())
    if label == 'arr/vec':
        targets = [0x3d52310] + [EDGES['reserve']]*3
        rels = [dict(f, symbol_va=d) for (f, _), d in zip(fields(obj), targets, strict=True)]
        item.update(base['placed'](obj, v, rels, img, fs, dyn))
        return item
    assert label in ('row/vec', 'row/ref') and len(src) == len(dst)
    borrowed = label == 'row/ref'
    rels = row_fields(obj, borrowed, img)
    placed = lib['place'](v, src, rels)
    pos = 424 if borrowed else 444
    diff = [i for i in range(len(dst)) if placed[i] != dst[i]]
    assert diff == [pos, pos+1]
    assert dst[pos-4:pos] == bytes([0x41, 0x80, 0x7e, 11 if borrowed else 27])
    assert placed[pos:pos+2] == bytes([1, 0x75]) and dst[pos:pos+2] == bytes([0, 0x74])
    assert [x for x in range(256) if (x != 1) == (x == 0)] == [0, 1]
    guard = dict(pc=v+pos-4, candidate=placed[pos-4:pos+3].hex(), target=dst[pos-4:pos+3].hex())
    return dict(**item, frame=frame, symbol=obj[1].name, guards=[guard], **row['hashes'](src, dst),
                source_hex=src.hex(), target_hex=dst.hex(), relocations=rels, mismatches=diff)


def bind(obj, img, dyn):
    rels = []
    for f, section in fields(obj):
        name = f['symbol']
        if f['kind'] == 2:
            label = 'location'
            f['data'] = seq['location'](obj[0], section, img, dyn, EDGES[label])
        elif '5btree3map' in name:
            assert 'Iterator4next' in name and '8Referrer' in name and '4User' in name
            label = 'tree'
        elif '8Referrer' in name:
            assert '9serialize' in name and ('14FallibleWriter' in name) != ('3Vech' in name)
            label = 'row/ref' if '14FallibleWriter' in name else 'row/vec'
        elif '5L1Map' in name:
            assert '7Address' in name and '5Timed' in name
            assert ('PartialEq' in name) != ('drop_in_place' in name)
            label = 'eq' if 'PartialEq' in name else 'drop'
        else:
            label = seq['role'](name)
        d = GOT[label] if f['kind'] == 9 else EDGES[label]
        rels.append(dict(**f, label=label, symbol_va=d))
    assert len(rels) == 33 and {f['label'] for f in rels} == EDGES.keys() | GOT.keys()
    return rels


def compare(run, img, fs, tools):
    obj, defs = objects(run)
    dyn = tools[2]
    rels = bind(obj, img, dyn)
    root = base['placed'](obj, VA, rels, img, fs, dyn)
    root['source_offset'] = 0
    root['unwind'] = base['unwind'](obj, root['frame'], img, tools)
    children = {}
    for f in rels:
        if f['kind'] == 4 and f['label'] != '_Unwind_Resume':
            assert children.setdefault(f['label'], f['symbol']) == f['symbol']
    assert len(children) == 15
    return root, [helper(k, defs[sym], img, fs, dyn) for k, sym in children.items()]


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = old['pretty'].image_tools(blob)
    old['references'](blob, tools, fs)
    root, helpers = compare('a', img, fs, tools)
    assert (root, helpers) == compare('b', img, fs, tools)
    root['caller'] = caller(img, fs)
    src, dst = bytes.fromhex(root['source_hex']), bytes.fromhex(root['target_hex'])
    rels = root['relocations']
    mask = {i for r in rels for i in range(r['offset'], r['offset']+4)}
    assert min(mask) >= 16 and len(mask) == 132
    copies = [v for v in fs.starts if img.read(v, 16) == src[:16] and fs.range_of(v)['end'] == v+N
              and all(i in mask or x == y for i, (x, y) in enumerate(zip(src, img.read(v, N))))]
    assert copies == [VA]
    assert all(img.read(VA+i, N) != dst for i in (-1, 1))
    for i, field in enumerate(rels):
        wrong = rels.copy()
        wrong[i] = dict(field, symbol_va=field['symbol_va']+1)
        assert lib['place'](VA, src, wrong) != dst
    linked = lib['place'](VA, src, rels)
    for bit in range(N*8):
        changed = bytearray(dst)
        changed[bit//8] ^= 1 << (bit % 8)
        assert changed != linked
    print(hex(VA), root['result']['raw_equal_bytes'], '/', N, 'raw,', len(rels),
          'placements,', N*8, 'single-bit changes rejected, unique equal shape')
    obj, _ = objects('plain')
    bad = obj[2].data()
    bad_rels = bind(obj, img, tools[2])
    assert len(bad) == N and [f['label'] for f in bad_rels] == [f['label'] for f in rels]
    assert bad[26:30].hex() == '48833a02' and dst[26:29].hex() == '833a02'
    placed = lib['place'](VA, bad, bad_rels)
    diff = [i for i in range(N) if placed[i] != dst[i]]
    assert diff[0] == 26 and diff[-1] < 0x200
    control = dict(source_hex=bad.hex(), relocations=bad_rels, mismatches=diff, **row['hashes'](bad, dst))
    print('plain', len(bad), 'bytes,', len(diff), 'placed differences', hex(diff[0]), 'through', hex(diff[-1]))
    for h in helpers:
        print(hex(h['start']), h['label'], h['object_size'], h['target_size'],
              'placed' if 'result' in h else h.get('mismatches', 'extent mismatch'))
    doc = dict(target_sha256=target.SHA256, records=[root], helpers=helpers, control=control, copies=copies)
    for name, data in [('bodies.bin', src), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
