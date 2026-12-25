"""RE-004 #3913. Full #115 code_to_referrer field writer and iterator control."""
import json
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-referral-codes'
base = runpy.run_path(str(HERE.parent/'RE-004-fees-users-map/census.py'))
seq, row, old, prior, lib, target, fields = (base[k] for k in
    ('seq', 'row', 'old', 'prior', 'lib', 'target', 'fields'))
VA, N = 0x413d530, 1445
WINDOW_PREFIX = 'node115-fees-referral-codes-'
LABELS = [VA]
GOT = {k: v for k, v in seq['GOT'].items() if k != 'panic_in_cleanup'}
EDGES = {k: seq['EDGES'][k][1] for k in (
    'arr/ref', 'key/ref', 'key/vec', 'tuple/ref', 'tuple/vec', 'reserve', 'end',
    'location', '_Unwind_Resume')}
EDGES.update({'code/ref': 0x41d35d0, 'code/vec': 0x41d31e0, 'tree': 0x37ca8e0})


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    assert (rec['start'], rec['end']) == (VA, VA+N) and rec['result']['relocation_qualified']
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path + '/bodies.bin', path + '/census.json'
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
             dependency='vendored-crates', label='rmp-serde code_to_referrer L1Map sequence',
             start=VA, end=VA+N, target_body_sha256=rec['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0, inlined size hints',
             boundary_basis='Full #115 FDE, code_to_referrer field call and post-ThinLTO collect_seq STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def caller(img, fs):
    parent, key, site = 0x3c13960, 0x3c145df, 0x3c14698
    assert target.callers(img, fs, VA) == [parent]
    ins = {i.address: i for i in prior['instructions'](img, fs, parent)}
    literal = key+7+ins[key].disp
    assert img.read(literal, 16) == b'code_to_referrer' and ins[key+7].op_str == 'edx, 0x10'
    assert ins[0x3c145fd].op_str == 'rsi, [r15 + 0x8f0]'
    assert ins[0x3c14654].op_str == 'r8d, 2' and ins[0x3c14690].op_str == 'rdx, [rsp + 8]'
    for pc, dest in [(0x3c145ee, 0x41c6110), (0x3c1463b, 0x4561d20), (site, VA)]:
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
            ('14FallibleWriter', '11collect_seq', '4maps4Iter', '6String', '4User'))]
    return obj, defs


def helper(label, obj, img, fs, dyn):
    v = EDGES[label]
    frame = fs.range_of(v)
    src = obj[2].data()
    dst = img.read(v, frame['end']-v)
    item = dict(label=label, start=v, object_size=len(src), target_size=len(dst))
    if label in ('tree', 'tuple/ref', 'tuple/vec'):
        assert len(src) != len(dst)
        return dict(**item, extent=frame, symbol=obj[1].name, **row['hashes'](src, dst),
                    source_hex=src.hex(), target_hex=dst.hex())
    free, grow, reserve = prior['FREE'], 0x43bd550, EDGES['reserve']
    targets = {
        'arr/ref': [0x3d52310] + [grow]*3 + [reserve]*3,
        'end': [EDGES['arr/ref'], free, prior['COPY'], free, grow, reserve, free, prior['UNWIND']],
        'reserve': [GOT['handle_error'], grow, GOT['handle_error']],
    }
    for mode, string in [('ref', 0x41c6110), ('vec', 0x41c6610)]:
        shared = [seq['EDGES'][stem+'/'+mode][1] for stem in ('arr', 'uint')] + [free]
        targets['code/'+mode] = shared + [string]
        targets['key/'+mode] = shared + [row['HEX'], string]
    rels = [dict(f, symbol_va=d) for (f, _), d in zip(fields(obj), targets[label], strict=True)]
    item.update(base['placed'](obj, v, rels, img, fs, dyn))
    return item


def bind(obj, img, dyn):
    rels = []
    for f, section in fields(obj):
        name = f['symbol']
        if f['kind'] == 2:
            label = 'location'
            f['data'] = seq['location'](obj[0], section, img, dyn, EDGES[label])
        elif '5btree3map' in name:
            assert 'Iterator4next' in name and '6String' in name and '4User' in name
            label = 'tree'
        elif 'serialize_element' in name and '6String' in name:
            assert ('14FallibleWriter' in name) != ('3Vech' in name)
            label = 'code/ref' if '14FallibleWriter' in name else 'code/vec'
        else:
            label = seq['role'](name)
        d = GOT[label] if f['kind'] == 9 else EDGES[label]
        rels.append(dict(**f, label=label, symbol_va=d))
    assert len(rels) == 21 and {f['label'] for f in rels} == EDGES.keys() | GOT.keys()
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
    assert len(children) == 10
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
    assert min(mask) >= 16 and len(mask) == 84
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
    assert diff[0] == 26 and diff[-1] < 0x150
    control = dict(source_hex=bad.hex(), relocations=bad_rels, mismatches=diff, **row['hashes'](bad, dst))
    print('plain', len(bad), 'bytes,', len(diff), 'placed differences', hex(diff[0]), 'through', hex(diff[-1]))
    for h in helpers:
        print(hex(h['start']), h['label'], h['object_size'], h['target_size'],
              'placed' if 'result' in h else 'extent mismatch')
    doc = dict(target_sha256=target.SHA256, records=[root], helpers=helpers, control=control, copies=copies)
    for name, data in [('bodies.bin', src), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
