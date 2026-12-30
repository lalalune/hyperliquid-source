"""RE-012 #3927. Replica greeting reads, lock cleanup and result lifetimes."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
COMMON = Path('research/work-items/RE-012-node115-replay-counter-5647da0/census.py')
spec = importlib.util.spec_from_file_location('counter', COMMON)
counter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(counter)
bp, readers, require, record = counter.bp, counter.readers, counter.require, counter.record

WINDOW_PREFIX = 'node115-fp-i3927-replica-counter-'
STATE, LIVE = 0x5648a30, 0x5649060
DROP_STATE, DROP_LIVE, BOOK = 0x562bc20, 0x5638bd0, 0x5644040
SIDE, NEXT = 0x5624e60, 0x51dda90
ROLES = {STATE: 'snapshot', LIVE: 'live', DROP_STATE: 'drop_in_place::<Snapshot>',
         DROP_LIVE: 'drop_in_place::<Live>', BOOK: 'drop_in_place::<Book>',
         SIDE: 'drop_in_place::<Result<VecDeque<', NEXT: '<IntoIter<'}
# Each reader uses the state publisher's observer sites in the same order.
# Live additionally imports memcpy after unlocking, for its 160-byte result.
common = counter.CASES[counter.SAVE][3]
CASES = {
    STATE: (1572, 0x2ace996, 76, [0x4e47ca0, *common[1:33], DROP_STATE, *common[33:]]),
    LIVE: (1560, 0x2acebc4, 80, [0x4e44fd0, *common[1:23], 0x64df508,
                                  *common[23:33], DROP_LIVE, *common[33:]]),
    DROP_STATE: (98, 0x564901d, 12, [0x64e5be0, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    DROP_LIVE: (166, 0x5649641, 0, [0x64df4a0, BOOK, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    BOOK: (362, None, 36, [0x64df4a0, 0x51dda90, 0x64df4a0, 0x51dda90,
                           SIDE, 0x63f0a50, 0x64df4c0]),
    SIDE: (171, 0x5644197, 0, [0x64df4a0, NEXT]),
    NEXT: (938, 0x56440d6, 20, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0,
                                0x64a36e8, 0x64df830, 0x64a37a8, 0x64df830]),
}
counter.CASES.update(CASES)


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp) / p.name).symlink_to(p.resolve())
        objects = readers.Objects(Path(tmp))
        models = list(objects.functions())
    result = {}
    for va, role in ROLES.items():
        if va in (SIDE, NEXT):
            m, = [item for item in models if item['role'].startswith(role)
                  and (va == SIDE or item['role'].endswith('::dying_next'))]
        else:
            m, = [item for item in models if item['role'] == role]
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


def callers(image):
    for va, lea, address, label in [
        (STATE, 0x2ace985, 0x917534, b'ReplicaCmd::compute_abci_greeting'),
        (LIVE, 0x2acebb0, 0x917555, b'ReplicaCmd::compute_no_abci_greeting'),
    ]:
        call = CASES[va][1]
        require(image.read(lea, 7) == b'\x48\x8d\x15' + struct.pack('<i', address-lea-7)
                and image.read(call-5, 5) == b'\xb9' + struct.pack('<I', len(label))
                and image.read(address, len(label), '.rodata') == label, 'caller label')
    require(image.read(0x5638c22, 5) == b'\xe9' + struct.pack('<i', BOOK-0x5638c27),
            'live cleanup tail jump')


def controls(image, models, inner, small, swap):
    for va in [STATE, LIVE]:
        m = inner[va]['model']
        size = CASES[va][0]
        require(len(m['body']) // 2 == size + 6 and
                not readers.maps.same(m, image.read(va, size)) and
                m['fields'][-1]['offset'] == size + 2 and
                m['fields'][-1]['role'] == 'panic_in_cleanup' and
                inner[va]['lsda'] != models[va]['lsda'], 'guard scope control')
        print(hex(va), 'inner lock rejected', size+6, m['fields'][-1]['role'],
              bp.digest(bytes.fromhex(m['body'])), inner[va]['lsda'])
    for variant, size_pair in [(small, '8+4'), (swap, '4+88')]:
        for va, item in variant.items():
            if va == NEXT and variant is small:
                continue
            require(item['model']['body'] == models[va]['model']['body'] and
                    counter.qualified(image.read(va, CASES[va][0]), va, item['model']),
                    'layout control')
        require(variant[BOOK]['relocations'] != models[BOOK]['relocations'], 'symbol control')
        m = variant[NEXT]['model']
        code = image.read(NEXT, CASES[NEXT][0])
        require(len(m['body']) == 2 * len(code) and
                counter.qualified(code, NEXT, m) == (variant is swap), 'iterator control')
        print(size_pair, 'matches six other bodies. Iterator', m['role'],
              bp.digest(bytes.fromhex(m['body'])), bp.compare(bytes.fromhex(m['body']),
                                                             code, variant[NEXT]['relocations']))


def iterator(image, cies, frames, va, source):
    size, site, n, dests = CASES[va]
    require(va == NEXT, 'iterator')
    require(image.read(site, 5, '.text') == b'\xe8' + struct.pack('<i', va - site - 5), 'caller')
    frame, = [f for f in frames if f['start'] < va + size and f['end'] > va]
    require((frame['start'], frame['end']) == (va, va + size), 'FDE coverage')
    native = record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    # Four extra DW_CFA_nop bytes in the final FDE of the object.
    require(len(native) == 80 and len(fde) == 84 and native[12:17] == fde[12:17]
            and fde[21:] == native[21:] + bytes(4), 'iterator CFI')
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and
            image.read(frame['lsda'], n).hex() == source['lsda'], 'iterator LSDA')
    code = image.read(va, size, '.text')
    m = source['model']
    body = bytes.fromhex(m['body'])
    for f, r in zip(m['fields'], source['relocations'], strict=True):
        require(f['offset'] == r['offset'] and r['addend'] == f['addend'] == -4
                and r['width'] == 4 and r['kind'] == f['kind'] in (2, 4, 9), 'relocation')
    edges = []
    for f, dest in zip(m['fields'], dests, strict=True):
        if dest in (0x64df4a0, 0x64df830):
            require(f['kind'] == 9 and f['role'] ==
                    ('_rjem_sdallocx' if dest == 0x64df4a0 else 'unwrap_failed'), 'iterator GOT')
            edges.append((f['role'], image.relative[dest]))
        else:
            path, line, col = f['location']
            require(f['kind'] == 2 and image.read(image.relative[dest], len(path)) == path.encode()
                    and image.read(dest+8, 16) == struct.pack('<QII', len(path), line, col),
                    'iterator location')
    require(counter.qualified(code, va, m), 'binding or constant')
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'], 'comparison')
    for i in range(size):
        wrong = bytearray(code)
        wrong[i] ^= 1
        require(not counter.qualified(wrong, va, m), 'mutation')
    for wrong in [code[:-1], code + b'\0']:
        require(not counter.qualified(wrong, va, m), 'extent')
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
    for i, (va, name) in enumerate([(STATE, 'replica state greeting read'),
                                     (LIVE, 'replica live greeting read')]):
        row = records[i]
        size = CASES[va][0]
        require(row['start'] == va and row['end'] == va + size and
                row['comparison']['relocation_qualified'], 'window')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), component='node-runtime', target='node115',
            label=f'{name} ({hex(va)})',
            start=va, end=va + size, source_kind='first-party clean-room rebuild',
            boundary_basis='Resolved caller, unique complete FDE, STT_FUNC, CFI and LSDA',
            target_body_sha256=row['target_sha256'], evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
            source=dict(path=binary, encoding='binary', offset=offset, length=size,
                        body_sha256=row['source_sha256'])))
        offset += size
    return dict(windows=windows, evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', nargs=2, type=Path)
    p.add_argument('--inner', type=Path)
    p.add_argument('--small', type=Path)
    p.add_argument('--swap', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = readers.Image()
    require(bp.digest(image.data) == readers.SHA, 'node #115')
    print(readers.SHA)
    callers(image)
    cies, frames = counter.eh_frame_records(image.data)
    slots = {0x64e5be0: 0x5a8b8e0, 0x64e0990: 0x1629690, 0x64e0168: 0x64efc58, 0x64df498: 0x141e264,
             0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64e1010: 0x1547530,
             0x64e01f8: 0x5bb59d0, 0x64e0f38: 0x5bb5650, 0x64df9f0: 0x5c87d50,
             0x64df4c0: 0x1680cab, 0x64df830: 0x1680c10, 0x64dffd0: 0x5c9d1a0,
             0x64df6e8: 0x141e3a0, 0x64e1020: 0x1548bb0, 0x64efa28: 0x5cad7b0}
    for slot, func in slots.items():
        require(image.relative[slot] == func, 'slot')
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        a, b = args.builds
        models = extract(a)
        require(a.resolve() != b.resolve() and models == extract(b), 'build drift')
        print('Two builds agree')
    else:
        require(not args.write, 'supply two builds')
        models = {row['start']: row['source'] for row in json.loads(report.read_bytes())['records']}
    if args.inner or args.small or args.swap or args.write:
        require(args.inner and args.small and args.swap, 'supply three controls')
        controls(image, models, extract(args.inner), extract(args.small), extract(args.swap))
    rows = [counter.check(image, cies, frames, va, models[va]) for va in CASES if va != NEXT]
    rows.append(iterator(image, cies, frames, NEXT, models[NEXT]))
    for row in rows:
        for role, address in row['edges']:
            if address in models:
                require(role == models[address]['model']['role'], 'cross-body edge')
    payload = json.dumps(dict(target_sha256=readers.SHA, slots=slots, records=rows), indent=2) + '\n'
    bodies = b''.join(bytes.fromhex(m['source']['model']['body']) for m in rows)
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
