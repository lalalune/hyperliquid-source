"""RE-005 #3912. Compact YY tagged serializer, Linux x86-64 node #115."""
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
START, TABLE = 0x512a040, 0x91b23c
PANIC, GROW = 0x64df730, 0x5963a10
LOCATIONS = {0x64a1ea0: (641, 42), 0x64a1f98: (747, 42)}
LITERALS = {0x91b6aa+i: bytes([x]) for i, x in enumerate(b'DQCPGOE')}
LITERALS.update({
    0x91b3d0: b']', 0x91b3c6: b'}', 0x459fd8: b'true', 0x91b3c8: b'false',
    0x91b62a: b'token', 0x91b62f: b'technicalStaker', 0x91b63e: b'treasuryStaker',
    0x91b64c: b'treasuryEvmAddress', 0x91b65e: b'evmRebalanceContract',
    0x91c251: b'internal error: entered unreachable code',
})
NAMES = {0x509a2b0: '25serialize_newtype_variant3tag', 0x50a3510: '13escape_string',
         0x4e1c250: '13serialize_raw', 0x5b2c010: '17extend_from_slice',
         GROW: '21do_reserve_and_handle', 0x50c5a90: 'OutcomeDeployOperation$GT$9serialize',
         0x5079ee0: 'SerializeStruct$GT$15serialize_field', 0x506d150: 'SerializeStruct$GT$15serialize_field',
         0x51317f0: '7address', 0x5131820: 'SerializeStructVariant$GT$5close', PANIC: 'panicking5panic'}
GAPS = {0x509a2b0, 0x50c5a90, 0x5079ee0, 0x506d150}


def route(im):
    site = 0x53b16f3
    require(im.ends[0x53affb0] == 0x53b2db0 and im.at(site, 1) == b'\xe8'
            and im.operand(site, 1) == START, 'Vote call')
    require(im.at(0x53b16c7, 8) == bytes.fromhex('4883c70848893c24')
            and im.at(im.operand(0x53b16cf, 3), 16) == b'VoteGlobalAction'
            and im.at(im.operand(0x53b16d6, 3), 2) == b'YY'
            and im.at(0x53b16dd, 11) == bytes.fromhex('ba1000000041b902000000')
            and im.at(site-5, 5) == bytes.fromhex('b95e000000'), 'YY')
    print('VoteGlobalAction YY at 0x53b16f3 ->', hex(START))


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
        return 'TaggedSerializer' in n and '25serialize_newtype_variant17' in n
    name, = [n for n in fs if selected(n)]
    obj, code, refs = fs[name]
    deps = folder/'x86_64-unknown-linux-gnu/release/deps'
    control, = [b for p in deps.glob('yy-*.yy.*.o') for n, b, _ in R.read_object(p)[0] if selected(n)]
    require(len(control) == 3857, 'consuming end')
    masks = [m for m, _ in refs]
    c = compare(code, im.body(START), masks)
    require(len(refs) == 93 and c['relocation_qualified'] and
            len(code) == im.ends[START]-START == 3846, 'complete body')
    rel = runpy.run_path(str(BASE/'RE-005-i3912-pretty-vote-variants/census.py'))['dynamics'](im)
    require(rel[PANIC] == 0x1680e60, 'panic slot')
    targets = {v.hex(): a for a, v in LITERALS.items()}
    seen, helpers, edges = {}, {}, []
    with obj.open('rb') as fh:
        elf = ELFFile(fh)
        for (m, sym), (f, (k, v)) in zip(hip['operands'](elf, name), refs, strict=True):
            off = m['offset']
            edge = dict(offset=off)
            if k == 'bytes':
                dest = targets[v]
                require(im.at(dest, len(v)//2) == bytes.fromhex(v), 'string')
                edge.update(literal=LITERALS[dest].decode())
            elif k == 'table':
                dest = TABLE
                offsets = [dest+x-START for x in struct.unpack('<7i', im.at(dest, 28))]
                require(off == 360 and v == offsets and len(set(v)) == 7
                        and all(0 <= i < len(code) for i in v), 'jump table')
                edge.update(arm_offsets=v)
            elif k == 'data':
                dest = {2294: 0x64a1ea0, 3831: 0x64a1f98}[off]
                edge.update(symbol=location(elf, sym, im, rel, dest))
            else:
                require(k == 'symbol', 'unexpected reference')
                if 'SerializeStruct$GT$15serialize_field' in v:
                    dest = {2020: 0x5079ee0, 2063: 0x506d150, 2106: 0x506d150}[off]
                else:
                    dest, = [a for a, label in NAMES.items() if label in v]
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
    require({e['destination'] for e in edges} == set(NAMES) | set(LITERALS) | set(LOCATIONS) | {TABLE},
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
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol', 'switch'),
                  "gap" if e["destination"] in GAPS else e.get("arm_offsets", "checked"))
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
        w = dict(id=f'node115-aw-compact-yy-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='VoteGlobalAction YY tagged compact JSON newtype variant',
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
