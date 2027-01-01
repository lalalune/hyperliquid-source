"""RE-005 #3912. CancelByCloidAction clone, Linux x86-64 node #115."""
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
START = 0x5b5c430
ERROR = '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error'
FIELDS = [(49, ERROR, 0x64df498), (77, '_rjem_malloc', 0x64df480),
          (109, 'memcpy', 0x64df508), (174, ERROR, 0x64df498)]


def route(im):
    root, table, arm = 0x5b3ea20, 0x93dcdc, 0x5b3f0ec
    require(im.ends[root] == 0x5b3fd42 and im.at(root+13, 18) == bytes.fromhex(
        '488b06482d86000000b914000000480f43c8'), 'selector')
    require(im.operand(0x5b3ea42, 3) == table and
            im.at(0x5b3ea49, 9) == bytes.fromhex('48630c884801c1ffe1'), 'jump')
    targets = [table+x for x in struct.unpack('<92i', im.at(table, 368))]
    require(all(root <= x < im.ends[root] for x in targets) and targets[4] == arm, 'table')
    require(im.at(arm, 8) == bytes.fromhex('4883c6084889e7e8') and
            im.operand(arm+7, 1) == START and
            im.at(0x5b3f109, 7) == bytes.fromhex('48c7038a000000'), 'arm')
    print('Action clone', hex(root), 'table', hex(table), 'arm 4', hex(arm),
          'call', hex(arm+7), '->', hex(START), 'tag 0x8a')


def bindings(im):
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        section = elf.get_section_by_name('.rela.dyn')
        require(section['sh_entsize'] == 24, 'ELF64 RELA')
        entries = [(addr, info, add) for addr, info, add in struct.iter_unpack('<QQq', section.data())
                   if addr in (0x64df480, 0x64df498, 0x64df508)]
        require(sorted(entries) == [(0x64df480, 8, 0x6355830), (0x64df498, 8, 0x141e264),
                                    (0x64df508, 7 << 32 | 6, 0)], 'dynamic bindings')
        sym = elf.get_section(section['sh_link']).get_symbol(7)
        require(sym.name == 'memcpy' and sym['st_shndx'] == 'SHN_UNDEF', 'import')
    result = {}
    for addr, info, add in entries:
        if info == 8:
            body = im.body(add)
            result[addr] = dict(relative=add, size=len(body), sha256=digest(body))
        else:
            result[addr] = dict(glob_dat=sym.name)
    return result


def extract(folder):
    (obj, name, body, refs), = [(p, n, b, r) for p in folder.glob('action.*.rcgu.o')
                               for n, b, r in R.read_object(p)[0] if '11copy_action17' in n]
    return obj, name, body, refs


def measure(folder, im):
    obj, name, code, refs = extract(folder/'slice')
    _, _, control, _ = extract(folder/'vector')
    require(len(control) == 164, 'vector control')
    masks = [m for m, _ in refs]
    c = compare(code, im.body(START), masks)
    require(c['relocation_qualified'] and len(code) == im.ends[START]-START == 178, 'body')
    edges = []
    for (m, symbol), (off, expected, dest) in zip(refs, FIELDS, strict=True):
        require(symbol == ('symbol', expected) and
                m == dict(offset=off, width=4, kind=9, addend=-4) and
                code[off-2:off+4] == b'\xff\x15'+bytes(4) and
                im.operand(START, off) == dest, 'GOTPCREL')
        edges.append(dict(offset=off, symbol=expected, destination=dest))
    row = dict(start=START, end=im.ends[START], source_offset=0, symbol=name,
               source_body_sha256=digest(code), target_body_sha256=digest(im.body(START)),
               relocations=masks, comparison=c, edges=edges)
    return dict(target_sha256=R.SHA, controls=dict(vector=len(control), sha256=digest(control)),
                bindings=bindings(im), records=[row]), code, [(obj, name, START)]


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
    for slot, binding in sorted(doc['bindings'].items()):
        print(hex(slot), binding)
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e["symbol"])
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
        w = dict(id=f'node115-aw-cloid-clone-{a:x}', component='action-wire', target='node115',
                 start=a, end=b, label='CancelByCloidAction clone under Action arm 4',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, tikv-jemallocator 0.6.0',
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
