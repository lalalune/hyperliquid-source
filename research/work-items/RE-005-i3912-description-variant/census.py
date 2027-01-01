"""RE-005 #3912. Compact JSON description fields under outcome operations."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items'
hip = runpy.run_path(str(BASE/'RE-005-i3912-hip3-map-entries/census.py'))
R, frame, require, digest, compare = (hip[k] for k in ('R', 'frame', 'require', 'digest', 'compare'))
load, upsert_windows = hip['load'], hip['upsert_windows']
START = 0x5131210
ROOT_VA, TABLE = 0x50c5a90, 0x91a1c8
LOC, SLOT, PANIC = 0x64a1f98, 0x64df730, 0x1680e60
ESC, GROW = 0x50a3510, 0x5963a10
STRINGS = {0x91b46c: b'description', 0x91c251: b'internal error: entered unreachable code'}


def route(im, fs, old):
    parent, = [n for n in fs if 'OutcomeDeployOperation$GT$9serialize' in n]
    _, body, refs = fs[parent]
    fields = {m['offset']: v for m, v in refs}
    tags = [b'changeOutcomeDescription', b'changeQuestionDescription']
    kind, table = fields[53]
    require(kind == 'table' and len(table) == 13, 'operation table')
    if old:
        require(im.operand(ROOT_VA, 53) == TABLE and table ==
                [TABLE+o-ROOT_VA for o in struct.unpack('<13i', im.at(TABLE, 52))], 'target table')
        hip['fixed'](im, ROOT_VA, fs[parent])
    require(len(body) == (8315 if old else 7425), 'parent size')
    calls = (1107, 3716) if old else (991, 3258)
    names = set()
    paths = []
    for i, off, tag in zip((4, 6), calls, tags, strict=True):
        key = table[i]+58
        limit = min(x for x in table if x > table[i])
        require(fields[key] == ('bytes', tag.hex()) and key < off-1 < limit
                and body[off-1] == 0xe8, 'arm')
        names.add(hip['child'](fs[parent], off))
        if old:
            require(im.at(im.operand(ROOT_VA, key), len(tag)) == tag
                    and im.operand(ROOT_VA, off) == START, 'node route')
        paths.append(dict(tag=tag.decode(), index=i, arm_offset=table[i], call_offset=off-1))
    name, = names
    require(('8ordinary' if old else 'SerializeStructVariant$GT$15serialize_field') in name, 'role')
    return name, dict(size=len(body), digest=digest(body), paths=paths)


def location(elf, sym, im, rel):
    sec = elf.get_section(sym['st_shndx'])
    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    require((r['r_offset'], r['r_info_type']) == (0, 1) and r['r_addend'] >= 0, 'path pointer')
    path = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    n, line, col = struct.unpack('<QII', sec.data()[8:])
    source = elf.get_section(path['st_shndx']).data()[path['st_value']+r['r_addend']:][:n]
    size, tl, tc = struct.unpack('<QII', im.at(LOC+8, 16))
    suffix = b'/src/ser.rs'
    require(len(source) == n and source.endswith(b'/json'+suffix) and im.at(rel[LOC], size).endswith(b'/serde_json'+suffix)
            and (line, col) == (tl, tc) == (747, 42), 'raw value variant location')
    return 'serde_json/src/ser.rs 747:42'


def measure(folder, im):
    old = hip['extract'](folder/'control')
    neg, target = route(im, old, True)
    bad = old[neg][1]
    require(len(bad) == 506 and any('Error6syntax' in v for _, (k, v) in old[neg][2] if k == 'symbol'),
            'ordinary field control')
    fs = hip['extract'](folder/'variant')
    name, source = route(im, fs, False)
    obj, code, refs = fs[name]
    masks = [m for m, _ in refs]
    c = compare(code, im.body(START), masks)
    require(c['relocation_qualified'] and len(code) == im.ends[START]-START == 497, 'complete field')
    sec, = [s for s in im.sections if s['name'] == '.rela.dyn']
    rel = {a: v for a, k, v in R.rows(im.at(sec['address'], sec['size'])) if k == 8}
    require(rel[SLOT] == PANIC, 'panic slot')
    destinations = [0x91b46c, ESC, ESC, 0x91c251, LOC, SLOT] + [GROW]*6
    edges, seen = [], {}
    with obj.open('rb') as fh:
        elf = ELFFile(fh)
        syms = hip['operands'](elf, name)
        for (m, sym), (field, (k, v)), dest in zip(syms, refs, destinations, strict=True):
            off = m['offset']
            kind = 9 if dest == SLOT else 4 if dest in (ESC, GROW) else 2
            require(m == field == dict(offset=off, kind=kind, width=4, addend=-4)
                    and code[off:off+4] == bytes(4) and im.operand(START, off) == dest, 'operand')
            edge = dict(offset=off, destination=dest)
            if dest == LOC:
                require(k == 'data', 'location field')
                edge.update(symbol=location(elf, sym, im, rel))
            elif dest in STRINGS:
                literal = STRINGS[dest]
                require((k, v) == ('bytes', literal.hex()) and im.at(dest, len(literal)) == literal, 'literal')
                edge.update(literal=literal.decode())
            else:
                expected = {ESC: '13escape_string', GROW: '21do_reserve_and_handle', SLOT: 'panicking5panic'}
                require(k == 'symbol' and expected[dest] in v and seen.setdefault(dest, v) == v, 'call')
                callee = rel[SLOT] if dest == SLOT else dest
                edge.update(symbol=R.short(v), binding=callee, source_size=len(fs[v][1]),
                            target_size=len(im.body(callee)), same_build_fixed=hip['fixed'](im, callee, fs[v]))
            edges.append(edge)
    row = dict(start=START, end=im.ends[START], source_offset=0, symbol=R.short(name),
               source_body_sha256=digest(code), target_body_sha256=digest(im.body(START)),
               relocations=masks, comparison=c, edges=edges)
    return dict(target_sha256=R.SHA, target_parent_control=target, variant_parent=source,
                control=dict(size=len(bad), digest=digest(bad)), records=[row]), code, [(obj, name, START)]


def mutations(raw, code, row):
    def accepts(b):
        return len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified'] and all(
            row['start']+e['offset']+4+struct.unpack_from('<i', b, e['offset'])[0] == e['destination']
            for e in row['edges'])
    require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'bounds')
    for i in range(len(raw)):
        b = bytearray(raw)
        b[i] ^= 1
        require(not accepts(b), 'mutation')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, repeat = args.build
    require(__debug__ and first.resolve() != repeat.resolve(), 'builds')
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    doc, blob, jobs = measure(first, im)
    second, code, other = measure(repeat, im)
    require((second, code) == (doc, blob), 'repeat')
    for obj, name, addr in other:
        frame.unwind(im, obj, name, addr)
    print('Two builds agree.')
    print('Parent lengths', doc['target_parent_control']['size'], doc['variant_parent']['size'])
    print('Ordinary control', doc['control'])
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol'),
                  e.get('source_size', ''), e.get('target_size', ''), end='')
            print(' same build' if 'same_build_fixed' in e else ' separate' if 'separate_equal' in e else ' differs' if 'source_size' in e else ' checked')
        frame.unwind(im, obj, name, addr)
        offset = row['source_offset']
        raw = im.body(addr)
        mutations(raw, blob[offset:offset+len(raw)], row)
    print('Rejected both extent changes per body and all', len(blob), 'XOR-1 mutations.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, blob), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    windows = []
    registry = load()
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        w = dict(id=f'node115-aw-description-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='OutcomeDeployOperation compact JSON description variant field',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, serde_json 1.0.154',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check',
                 evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary',
                 offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        require(hits == [w] or (args.register and not hits), 'occupied')
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
