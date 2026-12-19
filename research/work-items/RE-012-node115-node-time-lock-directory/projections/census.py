"""RE-012 #3927. Follow both set collectors to their vector specializations."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE.parent / 'listing'))
from listing import Base, GOT, LIST, RESUME, c, controls, digest, operands, reject, require, routes, symbol

WINDOW_PREFIX = 'node115-time-lock-projection-'
DIR, FILES, DIRS = 0x1501290, 0x1540a40, 0x153f470
TREE_F, TREE_D, PAIRS = 0x15b59e0, 0x15b58c0, 0x15b5b00
NEXT, DROP, VDROP = 0x153b6d0, 0x1537df0, 0x1539340
PROJECT = {FILES: 'non-directories', DIRS: 'directories'}
SIZES = {LIST: 203, DIR: 203, TREE_F: 274, TREE_D: 274, PAIRS: 242,
         FILES: 832, DIRS: 832, DROP: 127, 0x14cac50: 142, 0x14cab60: 233,
         0x1539de0: 207, 0x1539ce0: 247, 0x153f900: 892, 0x14cc980: 100}
SLOTS = {
    **GOT, 0x64e0970: (0x5c9ca30, '8read_dir'),
    0x64e0e58: (0x152d390, 'driftsort_main'), 0x64e0e60: (0x152d4b0, 'driftsort_main'),
    0x64df498: (0x141e264, 'raw_vec12handle_error'),
    0x64e0f18: (0x5caa920, 'Iterator4next'), 0x64e0b60: (0x5c98ca0, 'InnerReadDirE9drop_slow'),
    0x64df580: (0x635a790, '_rjem_rallocx'), 0x64df588: (0x635a7a0, '_rjem_realloc'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
}


class Late(Base):
    def __init__(self, folder):
        self.deps = folder / 'all'


def compare(folder, m, eh, frames):
    before = c.Objects(Base(folder))
    o = c.Objects(Late(folder))
    names = {LIST: o.find('non_directories17'), DIR: o.find('2fu11directories17')}
    records, negatives, slots = [], [], {}
    bodies = bytearray()

    def negative(objs, va, size, stage):
        name = names[va]
        e, idx, raw = objs.text(name)
        original = m.read(va, frames[va]['end'] - va)
        require(len(raw) == size != len(original), 'negative extent')
        edges = [(p, k, a, symbol(e, s)) for p, (k, a, s) in sorted(objs.links(e, idx).items())]
        negatives.append(dict(stage=stage, name=name, start=va, frame=frames[va],
                              source=raw.hex(), target=original.hex(), edges=edges))

    for va, length in SIZES.items():
        name = names[va]
        e, idx, raw = o.text(name)
        native = m.read(va, length)
        fields, links = operands(native, va), o.links(e, idx)
        require(len(raw) == length and fields.keys() == links.keys(), hex(va))
        controls(raw, va, fields, native)
        edges, relocs = [], []
        for p, (kind, addend, s) in sorted(links.items()):
            dst, label = fields[p], symbol(e, s)
            require(addend == -4, 'RELA addend')
            if kind == 9:
                target, part = SLOTS[dst]
                require(part in label and m.relative[dst] == target, 'GOT binding')
                slots[dst] = target
            else:
                require(kind == 4 and names.setdefault(dst, label) == label, 'direct binding')
            edges.append((p, label, dst))
            relocs.append(dict(offset=p, width=4, kind=kind, addend=addend))
        if va in (LIST, DIR):
            require(fields[71] == PAIRS and fields[169] == (TREE_F if va == LIST else TREE_D),
                    'dispatch to collector')
        if va in (TREE_F, TREE_D):
            require('BTreeSet' in name and fields[67] == (FILES if va == TREE_F else DIRS),
                    'dispatch to vector')
            wrong = DIRS if va == TREE_F else FILES
            reject(lambda: c.place(raw, va, {**fields, 67: wrong}.items(), native))
        if va in PROJECT:
            negative(before, va, 800, 'before late rotation')
            require('spec_from_iter..SpecFromIter' in name and
                    [p for p, dst in fields.items() if dst == NEXT] == [55, 164, 199, 407, 615]
                    and fields[774] == fields[814] == DROP and fields[795] == VDROP,
                    'iterator and cleanup')
            opcode = '8078180175' if va == FILES else 'f640180175'
            require(native[104:109].hex() == opcode[:-2] + '0f' and native[109] == 0x85
                    and native[464:469].hex() == opcode, 'both flag branches')
            sibling = DIRS if va == FILES else FILES
            reject(lambda: c.place(o.text(names[sibling])[2], va, fields.items(), native))
        records.append(dict(start=va, end=va+length, name=name, target=native.hex(),
                            source_offset=len(bodies), source_body_sha256=digest(raw),
                            target_body_sha256=digest(native), edges=edges, relocations=relocs,
                            raw_equal_bytes=sum(x == y for x, y in zip(raw, native, strict=True)),
                            unwind=c.metadata(o, e, idx, raw, m, eh, frames, va)))
        bodies.extend(raw)
    require(names[RESUME] == '_Unwind_Resume' and 'dying_next' in names[NEXT]
            and 'IntoIter' in names[DROP] and 'drop_in_place' in names[VDROP], 'direct helpers')
    for va, size in [(NEXT, 917), (VDROP, 120), (0x15bf2c0, 120),
                     (0x14c6d40, 298), (0x14c6f20, 451), (0x150bad0, 501)]:
        negative(o, va, size, 'late rotation')
    twin = o.find('spec_from_iter_nested..SpecFromIterNested')
    require(names[TREE_F] != names[TREE_D] and o.text(names[TREE_F])[2] == o.text(names[TREE_D])[2]
            and twin != names[FILES] and o.text(twin)[2] == o.text(names[FILES])[2], 'twins')
    return dict(records=records, negatives=negatives, slots=slots, excluded_twin=twin), bytes(bodies)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {f['start']: f for f in entries}
    caller = routes(m, frames)
    require(m.relative[0x64e0968] == DIR, 'directory slot')
    a, b = [compare(d, m, eh, frames) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    data, code = a
    for va in set(SIZES) | {r['start'] for r in data['negatives']}:
        end = frames[va]['end']
        require(SIZES.get(va, end-va) == end-va and
                [r for r in entries if r['start'] < end and va < r['end']] == [frames[va]],
                'unique complete FDE')
    doc = dict(target_sha256=sha, caller_sha256=caller, **data)
    raw = (json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode()
    print('RE-012 #3927 Linux x86-64 node #115', sha)
    for name, blob in [('census.json', raw), ('bodies.bin', code)]:
        if args.write:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, 'replay ' + name)
        print(name, digest(blob))
    for r in data['records']:
        print(hex(r['start']), 'raw equal', r['raw_equal_bytes'], 'fields', len(r['edges']),
              'placed', r['end'] - r['start'])
    for r in data['negatives']:
        print(hex(r['start']), r['stage'], 'unequal', len(r['source'])//2, len(r['target'])//2)


if __name__ == '__main__':
    main()


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT)
    code, evidence = [str(rel / name) for name in ('bodies.bin', 'census.json')]
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        if va not in PROJECT:
            continue
        require(row['end'] == va + 832 and len(row['relocations']) == 18, 'projection')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'),
            label='alloc Vec::from_iter on time-lock path pairs, ' + PROJECT[va],
            component='node-runtime', dependency='rust-alloc', target='node115',
            start=va, end=row['end'], target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=832, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='sysroot-crate rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    require([w['start'] for w in windows] == list(PROJECT), 'projection pair')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
