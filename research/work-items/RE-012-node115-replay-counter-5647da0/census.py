"""RE-012 #3927. Static comparison of the replay read counter and cleanup."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = ['tools', 'research/work-items/RE-002-node115-elf-json-struct-readers']
import byte_progress as bp
from fde_extents import eh_frame_records
import replay as readers
from replay import require

WINDOW_PREFIX = 'node115-fp-i3927-replay-counter-'
SAVE, CHAIN = 0x5648400, 0x5649df0
READ, DROP, GET, SHIM, FORCE = 0x5647da0, 0x562a660, 0x51eaff0, 0x56202f0, 0x56139b0
# Full FDE length, direct call site if applicable, LSDA length, ordered destinations.
CASES = {
    READ: (1630, 0x5a6d8fc, 68, [
        0x4e45700, 0x64e0990, 0x92a7f5, 0x453530, 0x5c842e0, 0x5c842e0, 0x5c84210,
        0x459010, 0x64e0168, 0x451210, 0x450170, 0x458d50, 0x459010, 0x64e0168,
        0x64df498, 0x64df480, 0x64df508, 0x64dfb50, 0x64e0168, 0x64df4a0,
        GET, 0x64aa860, 0x64e1010, 0x64e0168, 0x64e01f8, 0x64e0f38, 0x64aa6d8,
        0x64aa6c0, 0x64df9f0, 0x64e0168, 0x64e01f8, 0x64e0168, 0x64e0f38, DROP,
        0x63f0a50, DROP, 0x63f0a50, 0x64e0168, 0x64e0f38, 0x64e0f38, 0x64df4c0, 0x64df4c0]),
    SAVE: (1574, 0x5a396c4, 68, [
        0x4e47060, 0x64e0990, 0x92a7f5, 0x453530, 0x5c842e0, 0x5c842e0, 0x5c84210,
        0x459010, 0x64e0168, 0x451210, 0x450170, 0x458d50, 0x459010, 0x64e0168,
        0x64df498, 0x64df480, 0x64df508, 0x64dfb50, 0x64e0168, 0x64df4a0,
        GET, 0x64aa860, 0x64e1010, 0x64e0168, 0x64e01f8, 0x64e0f38, 0x64aa6d8,
        0x64aa6c0, 0x64df9f0, 0x64e0168, 0x64e01f8, 0x64e0168, 0x64e0f38,
        0x63f0a50, 0x64e0168, 0x64e0f38, 0x64e0f38, 0x64df4c0, 0x64df4c0]),
    CHAIN: (1565, 0x5a6cbfc, 68, [
        0x92a7be, 0x4e462b0, 0x64e0990, 0x92a7f5, 0x453530, 0x5c842e0, 0x5c842e0,
        0x5c84210, 0x459010, 0x64e0168, 0x451210, 0x450170, 0x458d50, 0x459010,
        0x64e0168, 0x64df498, 0x64df480, 0x64df508, 0x64e0168, 0x64dfb50, 0x64e0168,
        0x64df4a0, 0x64e0168, 0x64e0168, GET, 0x64aa860, 0x64e1010, 0x64e0168,
        0x64e01f8, 0x64e0f38, 0x64aa6d8, 0x64aa6c0, 0x64df9f0, 0x64e0168, 0x64e01f8,
        0x64e0168, 0x64e0f38, 0x64e0168, 0x63f0a50, 0x64e0168, 0x64e0f38, 0x64e0f38,
        0x64df4c0, 0x64df4c0]),
    DROP: (48, 0x5648395, 0, [0x64df4a0, 0x64df4a0]),
    GET: (411, 0x56481f8, 24, [0x5616320, 0x43bb25, 0x64df6e8, 0x64e1020, 0x64df508,
                               0x64df4a0, 0x51ef4f0, 0x63f0a50, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    SHIM: (75, None, 0, [0x64aa750, 0x64df830, 0x64dffd0]),
    FORCE: (75, None, 0, [0x64aa750, 0x64df830, 0x64dffd0]),
}


def record(data, off):
    return data[off:off + 4 + struct.unpack_from('<I', data, off)[0]]


def extract(path, control=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp) / p.name).symlink_to(p.resolve())
        objects = readers.Objects(Path(tmp))
        models = list(objects.functions())
    read, = [m for m in models if m['role'] == 'read']
    if control:
        return read
    save, = [m for m in models if m['role'] == 'visor']
    chain, = [m for m in models if m['role'] == 'chain']
    drop, = [m for m in models if m['role'] == 'drop_in_place::<Output>']
    once = [m for m in models if 'Observer' in m['role'] and 'Once' in m['role']]
    shim, = [m for m in once if 'shim:vtable' in m['role']]
    force, = [m for m in once if m['role'].startswith('<Once>::call_once_force')]
    # The update entry aliases wrap's section. Use the symbol naming its LSDA.
    entries = [m for m in models if m['role'].startswith('<Entry<String, Observer>>::or_insert_with')]
    entry, = [m for m in entries if 'wrap::' in m['role']]
    update, = [m for m in entries if 'update::' in m['role']]
    require(entry['body'] == update['body'] and entry['fields'] == update['fields'], 'entry alias')
    result = {}
    for va, m in zip(CASES, [read, save, chain, drop, entry, shim, force], strict=True):
        (obj, symbol), = [(f, s) for f in objects.files for s in f['symbols']
                          if s['st_info']['type'] == 'STT_FUNC' and objects.role(f, s) == m['role']
                          and s['st_size'] == len(m['body']) // 2]
        sec = symbol['st_shndx']
        if va == GET:
            require(any(s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] == sec
                        and s['st_value'] == symbol['st_value'] and s['st_size'] == symbol['st_size']
                        and objects.role(obj, s) == update['role'] for s in obj['symbols']),
                    'shared observer entry section')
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
    for va, role in [(0x5648a30, 'snapshot'), (0x5649060, 'live')]:
        model, = [m for m in models if m['role'] == role]
        result[va] = dict(model=model)
    return result


def qualified(code, va, m):
    return readers.maps.same(m, code) and all(
        va + f['offset'] + 4 + struct.unpack_from('<i', code, f['offset'])[0] == dest
        for f, dest in zip(m['fields'], CASES[va][3], strict=True))


def check(image, cies, frames, va, source):
    size, site, n, dests = CASES[va]
    if va == CHAIN:
        slot = 0x64ebca0
        require(image.read(site, 6, '.text') == b'\xff\x15' + struct.pack('<i', slot-site-6)
                and image.relative[slot] == va, 'chain caller')
    elif site:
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
    edges = []
    for f, dest in zip(m['fields'], dests, strict=True):
        if 'bytes' in f:
            data = bytes.fromhex(f['bytes'])
            require(image.read(dest, len(data), '.rodata') == data, 'literal')
        elif 'location' in f:
            path, line, col = f['location']
            if dest == 0x64aa860:
                require((path, line, col) == ('reader/timed.rs', 40, 22), 'model record site')
                path, line, col = 'base/src/bucket_guard.rs', 118, 21
            require(image.read(image.relative[dest], len(path)) == path.encode() and
                    image.read(dest+8, 16) == struct.pack('<QII', len(path), line, col), 'location')
        elif 'words' in f:
            words = readers.words(f['words'], dest, image)
            require(words and [a for _, a in words] == [SHIM, FORCE], 'vtable')
            edges.extend(words)
        else:
            role = f['role']
            if f['kind'] == 9 and dest in image.imports:
                require(image.imports[dest] == role, 'import')
            else:
                target = image.relative[dest] if f['kind'] == 9 else dest
                require(target in image.fdes or target in (0x64efc58, 0x63f0a50), hex(target))
                edges.append((role, target))
    require(qualified(code, va, m), 'binding or constant')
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
    for i, (va, name) in enumerate([(READ, 'replay read counter'), (SAVE, 'state publisher read counter'),
                                    (CHAIN, 'chain read counter')]):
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
    p.add_argument('--control', type=Path)
    p.add_argument('--nothrow', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = readers.Image()
    require(bp.digest(image.data) == readers.SHA, 'node #115')
    print(readers.SHA)
    cies, frames = eh_frame_records(image.data)
    slots = {0x64e0990: 0x1629690, 0x64e0168: 0x64efc58, 0x64df498: 0x141e264,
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
    if args.control:
        m = extract(args.control, True)
        size = len(m['body']) // 2
        require(size == 1645 and not readers.maps.same(m, image.read(READ, 1630)), 'control')
        print('Rejected inline body', size, 'vs 1630', bp.digest(bytes.fromhex(m['body'])))
    if args.nothrow:
        other = extract(args.nothrow)[READ]
        table = bytes.fromhex(other['lsda'])
        reference = bytes.fromhex(models[READ]['lsda'])
        require(other['model']['body'] == models[READ]['model']['body'] and
                len(table) == 64 and table[5:] == reference[9:] and
                reference[5:9] == bytes.fromhex('00700000'), 'unwind control')
        print('Rejected no-unwind LSDA with identical object code', table.hex())
    rows = [check(image, cies, frames, va, models[va]) for va in CASES]
    for va, length in [(0x5648a30, 1572), (0x5649060, 1560)]:
        code = image.read(va, length, '.text')
        m = models[va]['model']
        body = bytes.fromhex(m['body'])
        require(image.fdes[va] == va + length and len(body) == length + 6 and
                not readers.maps.same(m, code), 'partial extent')
        print(hex(va), len(body), 'vs', length, 'extent mismatch, no credit')
        rows.append(dict(start=va, end=va+length, source=models[va],
                         source_sha256=bp.digest(body), target_sha256=bp.digest(code),
                         status='extent-mismatch'))
    payload = json.dumps(dict(target_sha256=readers.SHA, slots=slots, records=rows), indent=2) + '\n'
    bodies = b''.join(bytes.fromhex(m['source']['model']['body']) for m in rows)
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
