"""RE-012 #3927. Rayon scheduling inside the #115 greeting snapshot read."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'replica', 'research/work-items/RE-012-node115-replica-counter-5648a30/census.py')
rep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rep)
bp, require, counter = rep.bp, rep.require, rep.counter
WINDOW_PREFIX = 'node115-i3927-greeting-pool-'
CROSS, COLD, DROP = 0x59ea8a0, 0x4f0d500, 0x5a431b0
TAIL = [0x928c8c, 0x64a8868, 0x64df730, 0x64bd860, 0x64df848]
RESUME, PANIC = 0x63f0a50, 0x64df4c0
CASES = {
    CROSS: (0x59eaa4c, 0x59ec10a, 0x139fbe8, 0x3e27b8, 52, [
        0x5669160, 0x5bbfe20, 0x64e6ca0, 0x64e6cb0, 0x64e6ca8,
        *TAIL, DROP, RESUME, PANIC]),
    COLD: (0x4f0d6a8, 0x59ec0fa, 0x130a760, 0x381bfc, 56, [
        0x56615f0, 0x5bbfe20, 0x64e6cc0, 0x64e6ca0, 0x649f858,
        0x64e09a8, 0x64e6ca8, *TAIL, 0x4f2f520, RESUME, PANIC]),
    DROP: (0x5a432af, 0x59eaa39, 0x13a4510, 0x3e5504, 20, [
        0x64e5be0, 0x64df4a0, 0x64df4a0, 0x64df4a0, RESUME]),
}
SLOTS = {0x64e6ca0: 0x5bbebc0, 0x64e6cb0: 0x5bbbb60, 0x64e6ca8: 0x5bc0d90,
         0x64e6cc0: 0x5bc0b40, 0x64e09a8: 0x5c9d1c0, 0x64df730: 0x1680e60,
         0x64df848: 0x1681e40, PANIC: 0x1680cab, 0x64e5be0: 0x5a8b8e0,
         0x64df4a0: 0x635de30}
ROLES = {CROSS: '<Registry>::in_worker_cross::', COLD: '<LocalKey<LockLatch>>::with::',
         DROP: 'drop_in_place::<StackJob<SpinLatch'}
INFO = {CROSS: ('vendored-crates', 'Rayon 1.12.1 cross-registry snapshot job'),
        COLD: ('rust-std', 'LocalKey::with for Rayon LockLatch snapshot job'),
        DROP: ('rust-core', 'drop_in_place of Rayon SpinLatch snapshot job')}
for va, (end, site, _, _, n, dest) in CASES.items():
    counter.CASES[va] = end-va, site, n, dest

# Preserve full failed comparisons too. GOTTPOFF input objects have not
# undergone linker relaxation. No fields of these functions are masked.
OPEN = {
    0x5444fa0: (0x5445292, '<ThreadPool>::install::'),
    0x59ebeb0: (0x59ec1f7, '<Registry>::in_worker::'),
    0x5669160: (0x56693db, '<StackJob<SpinLatch,'),
    0x56615f0: (0x56617f2, '<StackJob<LatchRef<LockLatch>,'),
    0x4f2f520: (0x4f2f623, 'drop_in_place::<StackJob<LatchRef<LockLatch>,'),
}


def extract(path):
    # The subtraction Location is defined in a different ThinLTO object.
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.*.o'):
            if p.name.startswith(('driver.probe.', 'driver.rayon_core-')):
                (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
        models = list(objects.functions())
    rep.ROLES = {}
    for va, prefix in ROLES.items():
        model, = [m for m in models if m['role'].startswith(prefix) and 'Snapshot' in m['role']]
        rep.ROLES[va] = model['role']
        for field in model['fields']:
            if 'location' in field:
                loc = field['location']
                if 'rayon-core-1.12.1/' in loc[0]:
                    loc[0] = 'rayon-core/' + loc[0].split('rayon-core-1.12.1/')[1]
    result = rep.extract(path)
    for va in (CROSS, COLD):
        full, = [m for m in models if m['role'] == rep.ROLES[va]]
        for f, orig in zip(full['fields'], result[va]['model']['fields'], strict=True):
            if orig.get('unread'):
                require(f['location'] == ['rayon-core/src/sleep/counters.rs', 258, 9]
                        and f['offset'] == orig['offset'], 'external counter Location')
                orig.pop('unread')
                orig['location'] = f['location']
    partial = {}
    for va, (_, prefix) in OPEN.items():
        obj, symbol = one_function(objects, prefix)
        sec = symbol['st_shndx']
        body = objects.data(obj, sec)
        require(not symbol['st_value'] and symbol['st_size'] == len(body), 'partial bounds')
        partial[va] = dict(role=objects.role(obj, symbol), body=body.hex(),
                           operands=[(off, r['r_info_type'], r['r_addend'])
                                     for off, r in sorted(obj['relocs'][sec].items())])
    return result, partial


def one_function(objects, prefix):
    pair, = [(f, s) for f in objects.files for s in f['symbols']
             if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
             and objects.role(f, s).startswith(prefix) and 'Snapshot' in objects.role(f, s)
             and (not prefix.startswith('<StackJob') or objects.role(f, s).endswith('::execute'))]
    return pair


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    rows = []
    offset = 0
    for i, (va, row) in enumerate(zip(CASES, records, strict=True)):
        end = CASES[va][0]
        dep, label = INFO[va]
        require((row['start'], row['end']) == (va, end) and
                row['comparison']['relocation_qualified'], 'row')
        rows.append(dict(id=WINDOW_PREFIX + format(va, 'x'), component='node-runtime',
                         target='node115', dependency=dep, label=label,
                         source_kind='rustc 1.95.0 ThinLTO dependency rebuild',
                         boundary_basis='Direct caller, complete FDE, object STT_FUNC, CFI and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
                         source=dict(path=binary, encoding='binary', offset=offset, length=end-va,
                                     body_sha256=row['source_sha256'])))
        offset += end-va
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def check(image, cies, frames, va, source):
    end, site, fde_va, lsda_va, n, dests = CASES[va]
    require(image.read(site, 5, '.text') == b'\xe8'+struct.pack('<i', va-site-5), 'caller')
    frame, = [f for f in frames if f['start'] < end and f['end'] > va]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (va, end, fde_va, lsda_va), 'extent')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(native[:4] == fde[:4] and native[12:17] == fde[12:17] and
            native[21:] == fde[21:], 'CFI')
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and
            image.read(frame['lsda'], n).hex() == source['lsda'], 'unwind')
    m = source['model']
    code = image.read(va, end-va, '.text')
    body = bytes.fromhex(m['body'])
    require(m['role'].startswith(ROLES[va]) and counter.qualified(code, va, m), 'body or operand')
    edges = []
    for f, r, dest in zip(m['fields'], source['relocations'], dests, strict=True):
        kind = f['kind']
        require(f['offset'] == r['offset'] and r['addend'] == f['addend'] == -4 and
                r['width'] == 4 and r['kind'] == kind in (2, 4, 9), 'relocation')
        if 'bytes' in f:
            data = bytes.fromhex(f['bytes'])
            require(kind == 2 and image.read(dest, len(data), '.rodata') == data, 'constant')
        elif 'location' in f:
            name, line, col = f['location']
            size, row, column = struct.unpack('<QII', image.read(dest+8, 16, '.data.rel.ro'))
            path = image.read(image.relative[dest], size, '.rodata')
            require(kind == 2 and path.endswith(name.encode()) and
                    (line, col) == (row, column), 'Location')
            edges.append((name, dest, image.relative[dest], size, row, column))
        elif dest in SLOTS:
            require(kind == 9 and image.relative[dest] == SLOTS[dest], 'GOT')
            edges.append((f['role'], dest, SLOTS[dest]))
        else:
            callback = dest in (0x5669160, 0x56615f0)
            require(kind == (2 if callback else 4) and (dest in image.fdes or dest == RESUME),
                    'direct target')
            if callback:
                require(f['role'].endswith('::execute'), 'callback')
            edges.append((f['role'], dest))
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'] and comp['equal_non_relocation_bytes'] == end-va-4*len(dests),
            'comparison')
    for i in range(len(code)):
        wrong = bytearray(code)
        wrong[i] ^= 1
        require(not counter.qualified(wrong, va, m), 'mutation')
    for wrong in [code[:-1], code+b'\0']:
        require(not counter.qualified(wrong, va, m), 'extent')
    print(hex(va), comp['raw_equal_bytes'], '/', len(body), 'raw,', len(dests), 'bound,',
          comp['equal_non_relocation_bytes'], 'unmasked, LSDA', n, 'rejected', len(code),
          'flips + 2 lengths')
    return dict(start=va, end=end, caller=site, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, operands=list(map(hex, dests)), edges=edges)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--controls', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = rep.readers.Image()
    require(bp.digest(image.data) == rep.readers.SHA, 'node #115')
    print(rep.readers.SHA)
    cies, frames = counter.eh_frame_records(image.data)
    for site in (0x4fc2450, 0x4fc2577):
        require(image.read(site, 5, '.text') == b'\xe8'+struct.pack('<i', 0x59ebeb0-site-5), 'dispatch')
    require(image.read(0x59ec0ed, 7, '.text') == b'\x48\x8d\x35'+struct.pack('<i', 0x64b7070-0x59ec0f4)
            and image.relative[0x64b7070] == 0x5a398a0, 'LockLatch accessor')
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        a, b = args.builds
        require(a.resolve() != b.resolve(), 'build directories')
        sources, partial = extract(a)
        require((sources, partial) == extract(b), 'two builds')
        print('Two independent exports agree')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        sources = {r['start']: r['source'] for r in doc['records']}
        partial = {r['start']: r['source'] for r in doc['unmatched']}
    rows = [check(image, cies, frames, va, sources[va]) for va in CASES]
    bodies = b''.join(bytes.fromhex(row['source']['model']['body']) for row in rows)
    unmatched = []
    for va, (end, prefix) in OPEN.items():
        frame, = [f for f in frames if f['start'] < end and f['end'] > va]
        require((frame['start'], frame['end']) == (va, end), 'open extent')
        code = image.read(va, end-va, '.text')
        obj = bytes.fromhex(partial[va]['body'])
        require(code != obj and partial[va]['role'].startswith(prefix), 'negative')
        diff = [i for i, (x, y) in enumerate(zip(code, obj)) if x != y] if len(obj) == len(code) else None
        print(hex(va), 'unmatched target', len(code), 'object', len(obj),
              'raw differences', len(diff) if diff is not None else 'unaligned')
        unmatched.append(dict(start=va, end=end, frame=frame, target_sha256=bp.digest(code),
                              source_sha256=bp.digest(obj), source=partial[va], raw_diff=diff))
    require(not args.write or args.controls, 'need controls')
    if args.controls:
        for path, variant, sizes in zip(args.controls, ('hidden', 'wider'),
                                        [(428, 424, 254), (425, 431, 254)], strict=True):
            alt, _ = extract(path)
            for va, length in zip(CASES, sizes, strict=True):
                m = alt[va]['model']
                data = bytes.fromhex(m['body'])
                print(variant, hex(va), len(data), bp.digest(data))
                require(len(data) == length, 'control size')
                code = image.read(va, CASES[va][0]-va)
                require(counter.qualified(code, va, m) == (len(code) == length), 'control')
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=rows,
                              unmatched=unmatched), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
