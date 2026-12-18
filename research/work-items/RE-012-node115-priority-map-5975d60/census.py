"""RE-012 #3927. Static comparison of the two priority-map visitors."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = ['tools', 'research/work-items/RE-002-node115-elf-json-struct-readers']
import byte_progress as bp
from fde_extents import eh_frame_records
import replay as readers
from replay import require

WINDOW_PREFIX = 'node115-fp-i3927-priority-map-'
MAP, SEQ, GROW, PAIR = 0x5975d60, 0x599d880, 0x5962620, 0x525cf50
# (FDE length, caller, length of the object's LSDA, operand destinations)
CASES = {
    MAP: (606, 0x4dabb59, 28, [
        0x525c660, 0x5ab1510, 0x5259050, 0x525a510, 0x64ebe70, 0x5259050, 0x64df4a0,
        0x4dacc40, 0x9385ec, 0x4fb4000, 0x64a41c8, 0x64df520, 0x64df4a0, 0x63f0a50]),
    SEQ: (376, 0x4daba01, 16, [
        PAIR, 0x64ebe70, 0x64df4a0, 0x4dacc40, 0x9385ec, 0x4fb4000, 0x64df4a0, 0x63f0a50]),
    GROW: (100, None, 0, [0x5963650, 0x64df498]),
    PAIR: (777, 0x599d8ed, 64, [
        0x525ca70, 0x5259050, 0x525ca70, 0x5ab1510, 0x525ca70, 0x525a7b0, 0x525a510,
        0x4effb80, 0x64a40e8, 0x4eff9e0, 0x64a40e8, 0x4eff9e0, 0x64a40e8, 0x525a070,
        0x525c020, 0x64df4a0, 0x64a41c8, 0x64df520, 0x64a4220, 0x64df848, 0x64a4220,
        0x64df520, 0x64df4a0, 0x63f0a50, 0x525b4d0, 0x525b4d0, 0x63f0a50, 0x64df4c0]),
}


def record(data, off):
    return data[off:off + 4 + struct.unpack_from('<I', data, off)[0]]


def extract(path, control=False):
    objects = readers.Objects(path / 'target/release/deps')
    models = list(objects.functions())
    result = {}
    for va, tag in [(MAP, 'MapVisitor<Key, usize> as Visitor>::visit_map'),
                    (SEQ, 'MapVisitor<Key, usize> as Visitor>::visit_seq'),
                    (GROW, '<RawVec<(Key, usize)>>::grow_one'),
                    (PAIR, 'next_element_seed::<PhantomData<(Key, usize)>>')]:
        m, = [model for model in models if tag in model['role']]
        if control:
            result[va] = m
            continue
        (obj, symbol), = [(f, s) for f in objects.files for s in f['symbols']
                          if s['st_info']['type'] == 'STT_FUNC' and objects.role(f, s) == m['role']
                          and s['st_size'] == len(m['body']) // 2]
        sec = symbol['st_shndx']
        require(objects.data(obj, sec).hex() == m['body'], 'symbol extent')
        relocs = []
        for off, r in sorted(obj['relocs'][sec].items()):
            ref = obj['symbols'][r['r_info_sym']]
            relocs.append(dict(offset=off, width=4, kind=r['r_info_type'],
                               addend=r['r_addend'], symbol=objects.name(obj, ref)))
        eh = obj['elf'].get_section_index('.eh_frame')
        lsda = obj['elf'].get_section_index('.gcc_except_table.' + symbol.name)
        pointers = {}
        for off, r in obj['relocs'][eh].items():
            idx = obj['symbols'][r['r_info_sym']]['st_shndx']
            if idx == sec or (lsda is not None and idx == lsda):
                require(idx not in pointers and r['r_info_type'] == 2 and not r['r_addend'], 'FDE reloc')
                pointers[idx] = off
        start = pointers[sec] - 8
        if lsda is not None:
            require(pointers[lsda] == start + 17, 'LSDA pointer')
        result[va] = dict(model=m, symbol=symbol.name, relocations=relocs,
                          fde=record(objects.data(obj, eh), start).hex(),
                          lsda='' if lsda is None else objects.data(obj, lsda).hex())
    return result


def qualified(code, va, m):
    return readers.maps.same(m, code) and all(
        va + f['offset'] + 4 + struct.unpack_from('<i', code, f['offset'])[0] == dest
        for f, dest in zip(m['fields'], CASES[va][3], strict=True))


def check(image, cies, frames, va, source):
    size, site, n, dests = CASES[va]
    if site:
        require(image.read(site, 5, '.text') == b'\xe8' + struct.pack('<i', va - site - 5), 'caller')
    frame, = [f for f in frames if f['start'] < va + size and f['end'] > va]
    require((frame['start'], frame['end']) == (va, va + size), 'FDE coverage')
    native = record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    cut = 21 if n else 17
    require(native[12:17] == fde[12:17] and native[cut:] == fde[cut:] and
            native[:4] == fde[:4], f'CFI {hex(va)} {native.hex()} {fde.hex()}')
    if n:
        require(cies[frame['cie']]['personality_slot'] == 0x64efa28, 'personality')
        require(image.read(frame['lsda'], n).hex() == source['lsda'], 'LSDA')
    else:
        require(not frame.get('lsda') and not source['lsda'], 'unexpected LSDA')
    code = image.read(va, size, '.text')
    m = source['model']
    body = bytes.fromhex(m['body'])
    for f, r in zip(m['fields'], source['relocations'], strict=True):
        require(f['offset'] == r['offset'] and r['addend'] == f['addend'] == -4
                and r['width'] == 4 and r['kind'] == f['kind'] in (2, 4, 9), 'relocation')
    edges = readers.match(m, code, va, image)
    require(edges is not None and qualified(code, va, m), 'binding or constant')
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'], 'comparison')
    for i in range(size):
        wrong = bytearray(code)
        wrong[i] ^= 1
        require(not qualified(wrong, va, m), 'mutation')
    for wrong in [code[:-1], code + b'\0']:
        require(not qualified(wrong, va, m), 'extent')
    print(hex(va), comp['raw_equal_bytes'], '/', size, 'raw,', len(dests), 'bound,',
          comp['equal_non_relocation_bytes'], 'unmasked, LSDA', n, 'rejected', size, 'flips + 2 lengths')
    return dict(start=va, end=va + size, caller=site, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, operands=list(map(hex, dests)), edges=edges)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    offset = 0
    for i, (va, name) in enumerate([(MAP, 'visit_map'), (SEQ, 'visit_seq')]):
        row = records[i]
        size = CASES[va][0]
        require(row['start'] == va and row['end'] == va + size and
                row['comparison']['relocation_qualified'], 'window')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), component='foundation', target='node115',
            label=f'L1Map {name} for gossip priority Ip and usize ({hex(va)})',
            start=va, end=va + size, source_kind='first-party clean-room rebuild',
            boundary_basis='Direct map caller, unique complete FDE, STT_FUNC, CFI and LSDA',
            target_body_sha256=row['target_sha256'], evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
            source=dict(path=binary, encoding='binary', offset=offset, length=size,
                        body_sha256=row['source_sha256'])))
        offset += size
    return dict(windows=windows, evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', nargs=2, type=Path)
    p.add_argument('--controls', nargs=2, type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = readers.Image()
    require(bp.digest(image.data) == readers.SHA, 'node #115')
    print(readers.SHA)
    cies, frames = eh_frame_records(image.data)
    slots = {0x64ebe70: GROW, 0x64df4a0: 0x635de30, 0x64df520: 0x1681da0,
             0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0}
    for slot, func in slots.items():
        require(image.relative[slot] == func, 'slot')
    require(image.read(0x9385ec, 13, '.rodata') == b'duplicate key', 'duplicate')
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        a, b = args.builds
        models = extract(a)
        require(a.resolve() != b.resolve() and models == extract(b), 'build drift')
        print('Two builds agree')
    else:
        require(not args.write, 'supply two builds')
        models = {row['start']: row['source'] for row in json.loads(report.read_bytes())['records']}
    if args.controls:
        for path, sizes in zip(args.controls, [(608, 376), (589, 359)]):
            negative = extract(path, True)
            for va, size in zip([MAP, SEQ], sizes):
                m = negative[va]
                code = image.read(va, CASES[va][0], '.text')
                require(len(m['body']) // 2 == size and not readers.maps.same(m, code), 'control')
                print('Rejected', hex(va), size, 'vs', len(code), bp.digest(bytes.fromhex(m['body'])))
    rows = [check(image, cies, frames, va, models[va]) for va in CASES]
    payload = json.dumps(dict(target_sha256=readers.SHA, slots=slots, records=rows), indent=2) + '\n'
    bodies = b''.join(bytes.fromhex(m['source']['model']['body']) for m in rows)
    if args.write:
        report.write_text(payload)
        binary.write_bytes(bodies)
    require(report.read_text() == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
