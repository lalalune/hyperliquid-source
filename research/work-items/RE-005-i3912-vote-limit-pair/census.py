"""RE-005 #3912. Pair and scalar limits in one offline vote_global build."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
BASE = ROOT / 'research/work-items'
HERE = Path(__file__).resolve().parent
scalar = runpy.run_path(str(BASE/'RE-010-i3924-action-dispatch-perp-dex-limits-wave3/verify.py'))
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

PAIRS = {0x53a3370: (0x538cd30, 0x539597c, 0x41c0),
         0x53a43c0: (0x5397b50, 0x53a079c, 0x4d30)}
SCALARS = [a for a, _, _, _ in scalar['TARGETS'] if a >= 0x5122670]


def extract(folder):
    result = {'set_pair': [], 'apply_limit_1': []}
    for obj in sorted(folder.glob('app-*.app.*.rcgu.o')):
        for name, code, fields in R.read_object(obj)[0]:
            for key in result:
                if key+'17h' in name:
                    with obj.open('rb') as f:
                        refs = operands(ELFFile(f), name)
                    require([m for m, _ in refs] == [m for m, _ in fields], name)
                    result[key].append((obj, name, code, fields))
    require([len(v) for v in result.values()] == [2, 8], 'family cardinality')
    return result


def placed(address, code, fields, anchors):
    # Resolve from symbol identities and independent GOT/PLT witnesses only.
    body = bytearray(code)
    edges = []
    for m, (kind, sym) in fields:
        off = m['offset']
        require(kind == 'symbol' and m['width'] == 4 and m['addend'] == -4
                and code[off:off+4] == bytes(4), 'object field')
        dest, label, rule = scalar['resolve_elf_reloc'](sym, m['kind'], anchors)
        struct.pack_into('<i', body, off, dest - (address + off + 4))
        edges.append(dict(offset=off, symbol=label, destination=dest, basis=rule))
    require(len(edges) == 6, 'six edges')
    return bytes(body), edges


def measure(folder, image, anchors):
    controls = {}
    for setting, sizes in [('default', (714, 605)), ('16', (519, 445))]:
        groups = extract(folder/setting)
        for (name, entries), size in zip(groups.items(), sizes, strict=True):
            require(all(len(c) == size for _, _, c, _ in entries), (setting, name))
            controls[setting+'_'+name] = dict(size=size, hashes=sorted(digest(c) for _, _, c, _ in entries))
    groups = extract(folder/'24')
    scalars = {}
    for addr in SCALARS:
        code, = [c for _, _, c, refs in groups['apply_limit_1']
                 if placed(addr, c, refs, anchors)[0] == image.body(addr)]
        scalars[hex(addr)] = digest(code)
    require(len(set(scalars.values())) == 8, 'eight distinct scalar witnesses')
    rows, blob, unwind = [], b'', []
    for addr, (parent, pc, offset) in PAIRS.items():
        require(parent <= pc < image.ends[parent] and image.at(pc, 1) == b'\xe8'
                and image.operand(parent, pc-parent+1) == addr
                and image.at(pc+5, 7) == bytes.fromhex('66817c2420a201'), 'vote call and Ok test')
        (obj, name, code, fields), = (
            fn for fn in groups['set_pair'] if struct.unpack_from('<I', fn[2], 48)[0] == offset)
        raw = image.body(addr)
        require(len(raw) == len(code) == 519, 'pair extent')
        require(raw[0xb2:0xb8] == bytes.fromhex('4983fc657225')
                and raw[0xd3:0xd8] == bytes.fromhex('66c7035801')
                and raw[0x121:0x126] == bytes.fromhex('66c7035601')
                and raw[0x1d0:0x1d5] == bytes.fromhex('66c703a201'), 'length and result tags')
        masks = [m for m, _ in fields]
        require([(m['offset'], m['kind']) for m in masks] ==
                [(199, 9), (255, 9), (425, 9), (460, 9), (507, 9), (515, 4)], 'field layout')
        result = compare(code, raw, masks)
        relocated, edges = placed(addr, code, fields, anchors)
        require(result['relocation_qualified'] and relocated == raw, 'all six resolved')
        other, = [c for _, _, c, _ in groups['set_pair'] if c != code]
        wrong = compare(other, raw, masks)
        require(wrong['non_relocation_difference_offsets'] ==
                [48, 49, 55, 56, 62, 63, 78, 79, 230, 231], 'cross-layout control')
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            require(not compare(code, bad, masks)['relocation_qualified'] or any(
                addr+e['offset']+4+struct.unpack_from('<i', bad, e['offset'])[0] != e['destination']
                for e in edges), 'mutation')
        rows.append(dict(start=addr, end=image.ends[addr], parent=parent, call=pc,
                         global_offset=offset, source_offset=len(blob), symbol=R.short(name),
                         source_body_sha256=digest(code), target_body_sha256=digest(raw),
                         comparison=result, relocations=masks, edges=edges,
                         resolved_body_sha256=digest(relocated)))
        blob += code
        unwind.append((obj, name, addr))
    return dict(target_sha256=R.SHA, anchors=anchors, controls=controls,
                scalar_witnesses=scalars, records=rows), blob, unwind


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, second = args.build
    require(__debug__ and first.resolve() != second.resolve(), 'distinct builds with assertions')
    raw, _, anchors = scalar['load_elf_anchors'](ROOT)
    image = R.Image(raw)
    print('Linux x86-64 node #115', digest(raw))
    doc, blob, jobs = measure(first, image, anchors)
    require(measure(second, image, anchors)[:2] == (doc, blob), 'repeat')
    for key, control in doc['controls'].items():
        print(key, control['size'], 'bytes x', len(control['hashes']))
    print('24: all eight 605-byte scalar witnesses equal after resolution')
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(row['call']), '->', hex(addr), hex(row['end']), c['raw_equal_bytes'],
              'raw', c['equal_non_relocation_bytes'], 'fixed, 519 equal after resolution')
        for e in row['edges']:
            print(e['offset'], e['symbol'], hex(e['destination']))
        frame.unwind(image, obj, name, addr)
    print('Rejected layout swaps and all 1038 XOR-1 mutations.')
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
        w = dict(id=f'node115-aw-vote-limit-pair-{a:x}', component='action-wire', target='node115',
                 start=a, end=b, label='vote_global PerpDex paired limit setter',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, partial unroll threshold 24',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA',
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
