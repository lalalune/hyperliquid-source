"""RE-005 #3912. Pretty validator action serializer, Linux x86-64 node #115."""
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
START, FIELD = 0x53846e0, 0x5438b20
PANIC, GROW = 0x64df730, 0x5963a10
LOCATIONS = {0x64a80d8: (747, 42), 0x64a1eb8: (664, 42)}
ERROR = b'internal error: entered unreachable code'
LITERALS = {
    0x9248d5: b'changeProfile', 0x9246fe: b'node_ip', 0x45a108: b'name',
    0x924705: b'description', 0x459698: b'unjailed', 0x924710: b'disable_delegations',
    0x924723: b'commission_bps', 0x458d00: b'register', 0x9248e2: b'unregister',
    0x9246ec: b'profile', 0x9246f3: b'initial_wei', 0x9254b5: ERROR, 0x91c251: ERROR,
}
NAMES = {
    0x5325580: '24serialize_struct_variant', 0x50755e0: '15serialize_entry',
    0x50756d0: '15serialize_entry', 0x5438bf0: '5field', 0x5438600: '5field',
    0x5438290: '5field', 0x5438520: 'SerializeStructVariant$GT$15serialize_field',
    0x50a3510: '13escape_string', 0x510d230: '13serialize_key',
    0x51a9ae0: 'CValidatorProfile$GT$9serialize', 0x5072220: '15serialize_entry',
    0x50877d0: '15serialize_entry', 0x5438fc0: 'SerializeStructVariant$GT$5close',
    PANIC: 'panicking5panic', GROW: '21do_reserve_and_handle',
}
GAPS = {0x51a9ae0, 0x5072220, 0x50877d0}
DEST = [
    0x9248d5, 0x5325580, 0x9246fe, 0x50755e0, 0x45a108, 0x50756d0,
    0x924705, 0x50756d0, 0x459698, 0x5438bf0, 0x924710, 0x5438600,
    0x924723, 0x5438290, 0x5438520, 0x458d00, 0x5325580, 0x9248e2,
    0x50a3510, 0x9246ec, 0x510d230, 0x51a9ae0, 0x459698, 0x5072220,
    0x9246f3, 0x50877d0, 0x5438fc0, 0x9254b5, 0x64a80d8, PANIC,
    GROW, GROW, 0x91c251, 0x64a1eb8, PANIC, GROW,
]


def route(im):
    require(im.at(0x53bf1c0, 4) == bytes.fromhex('488d7308')
            and im.at(im.operand(0x5438b30, 3), 1) == b'a'
            and im.at(0x5438b37, 5) == bytes.fromhex('ba01000000'), 'field a')
    for base, site, dest in [(0x53bda70, 0x53bf1f6, FIELD), (FIELD, 0x5438b76, START)]:
        require(base <= site < im.ends[base]-4 and im.at(site, 1) == b'\xe8'
                and im.operand(site, 1) == dest, 'vote call')
        print(hex(base), hex(site), '->', hex(dest))


def external(folder, name, im, rel, dest):
    # ThinLTO put the second panic message and Location in a peer unit.
    hits = []
    for path in (folder/'objects').glob('cv-*.cv.*.o'):
        with path.open('rb') as fh:
            elf = ELFFile(fh)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                if dest in LOCATIONS:
                    hits.append(location(elf, sym, im, rel, dest))
                else:
                    sec = elf.get_section(sym['st_shndx'])
                    require(sym['st_value'] == 0 and sym['st_size'] == len(ERROR)
                            and sec.data() == im.at(dest, len(ERROR)) == ERROR, 'peer literal')
                    hits.append(ERROR.decode())
    value, = hits
    return value


def location(elf, sym, im, rel, dest):
    sec = elf.get_section(sym['st_shndx'])
    require(sym['st_value'] == 0 and len(sec.data()) == 24, 'location')
    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    require((r['r_offset'], r['r_info_type']) == (0, 1) and r['r_addend'] >= 0, 'path pointer')
    path = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    n, line, col = struct.unpack('<QII', sec.data()[8:])
    source = elf.get_section(path['st_shndx']).data()[path['st_value']+r['r_addend']:][:n]
    size, tl, tc = struct.unpack('<QII', im.at(dest+8, 16))
    require(len(source) == n and source.endswith(b'/json/src/ser.rs')
            and im.at(rel[dest], size).endswith(b'/serde_json/src/ser.rs')
            and (line, col) == (tl, tc) == LOCATIONS[dest], 'diagnostic')
    return f'serde_json/src/ser.rs {line}:{col}'


def measure(folder, im):
    fs = hip['extract'](folder/'objects')
    def selected(n):
        return 'CValidatorAction' in n and '9serialize17' in n
    name, = [n for n in fs if selected(n)]
    obj, code, refs = fs[name]
    deps = folder/'x86_64-unknown-linux-gnu/release/deps'
    control, = [b for p in deps.glob('cv-*.cv.*.o') for n, b, _ in R.read_object(p)[0] if selected(n)]
    require(len(control) == 904, 'consuming end')
    masks = [m for m, _ in refs]
    c = compare(code, im.body(START), masks)
    require(len(refs) == 36 and c['relocation_qualified'] and
            len(code) == im.ends[START]-START == 884, 'complete body')
    rel = runpy.run_path(str(BASE/'RE-005-i3912-pretty-vote-variants/census.py'))['dynamics'](im)
    require(rel[PANIC] == 0x1680e60, 'panic slot')
    seen, helpers, edges = {}, {}, []
    with obj.open('rb') as fh:
        elf = ELFFile(fh)
        for (m, sym), (f, (k, v)), dest in zip(hip['operands'](elf, name), refs, DEST, strict=True):
            off = m['offset']
            edge = dict(offset=off)
            if off in (829, 836):
                require(k == 'symbol' and v.startswith('anon.') and sym['st_shndx'] == 'SHN_UNDEF',
                        'cross-unit symbol')
                edge.update(symbol=external(folder, v, im, rel, dest))
            elif dest in LITERALS:
                text = LITERALS[dest]
                require((k, v) == ('bytes', text.hex()) and im.at(dest, len(text)) == text, 'literal')
                edge.update(literal=text.decode())
            elif dest in LOCATIONS:
                require(k == 'data', 'location')
                edge.update(symbol=location(elf, sym, im, rel, dest))
            else:
                require(k == 'symbol' and NAMES[dest] in v, 'symbol role')
                require(seen.setdefault(dest, v) == v, 'consistent symbol')
                edge.update(symbol=R.short(v))
                if dest not in helpers:
                    a = rel[PANIC] if dest == PANIC else dest
                    _, body, fields = fs[v]
                    target = im.body(a)
                    h = dict(binding=a, source_size=len(body), target_size=len(target),
                             source_sha256=digest(body), target_sha256=digest(target))
                    if len(body) == len(target):
                        h.update(comparison=compare(body, target, [m for m, _ in fields]))
                    require(h.get('comparison', {}).get('relocation_qualified', False) == (dest not in GAPS),
                            hex(dest))
                    helpers[dest] = h
            kind = 9 if dest == PANIC else 4 if dest in NAMES else 2
            require(m == f == dict(offset=off, kind=kind, width=4, addend=-4)
                    and code[off:off+4] == bytes(4) and im.operand(START, off) == dest, 'operand')
            edge.update(destination=dest)
            edges.append(edge)
    require(seen.keys() == NAMES.keys() and len(set(seen.values())) == len(seen), 'helpers')
    require({e['destination'] for e in edges} == set(NAMES) | set(LITERALS) | set(LOCATIONS),
            'destinations')
    row = dict(start=START, end=im.ends[START], source_offset=0, symbol=R.short(name),
               source_body_sha256=digest(code), target_body_sha256=digest(im.body(START)),
               relocations=masks, comparison=c, edges=edges)
    return dict(target_sha256=R.SHA, controls=dict(consuming_end=len(control), sha256=digest(control)),
                helpers=helpers, records=[row]), code, [(obj, name, START)]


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
    route(im)
    print("Controls", doc["controls"])
    for dest, helper in doc["helpers"].items():
        print(hex(dest), helper["source_size"], helper["target_size"],
              helper.get("comparison", {}).get("non_relocation_difference_offsets", "unequal lengths"))
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol'),
                  "gap" if e["destination"] in GAPS else "checked")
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
    for i, row in enumerate(doc['records'][:1]):
        a, b = row['start'], row['end']
        w = dict(id=f'node115-aw-validator-pretty-{a:x}', component='action-wire', target='node115',
                 start=a, end=b, label='CValidatorAction pretty JSON under VoteGlobalAction',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154',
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
