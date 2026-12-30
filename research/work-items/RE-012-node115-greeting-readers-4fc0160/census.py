"""Offline complete-FDE comparison of the node #115 two inner greeting callbacks."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'replica', 'research/work-items/RE-012-node115-replica-counter-5648a30/census.py')
rep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rep)
bp, require, counter = rep.bp, rep.require, rep.counter
WINDOW_PREFIX = 'node115-fp-i3927-live-greeting-'
LIVE, STATE = 0x4fc0160, 0x4fc2330
ROLES = {LIVE: 'live', STATE: 'snapshot'}
SITES = [0x4f24af8, 0x4f252c6]
NOW, SUB, COPY = 0x5c842e0, 0x5c84210, 0x64df508
FLOATS = [0x451210, 0x450170, 0x458d50]
UNLOCK, PANIC = 0x64e0fe8, 0x64df4c0
DEST = [
    NOW, 0x64e0fd8, NOW, SUB, 0x459010, 0x5a39880, COPY, *FLOATS, 0x459010,
    NOW, SUB, 0x5a39880, COPY, NOW, SUB, *FLOATS, COPY, NOW, SUB, *FLOATS,
    0x459010, COPY, 0x64e1028, COPY, 0x64e7058, 0x64eb1a8, COPY, UNLOCK,
    0x64b7070, 0x4f09cd0, 0x64b7070, 0x4f09cd0, 0x59e8790, 0x59e8790,
    0x4f30d10, PANIC, 0x4f34450, UNLOCK, PANIC, 0x4f34450, PANIC, 0x4f2d8c0,
    0x63f0a50, UNLOCK, PANIC,
]
SLOTS = {0x64e0fd8: (0x5bb1a60, 'lock_shared_slow'), UNLOCK: (0x5bb2110, 'unlock_shared_slow'),
         0x64e1028: (0x1562120, '4draw'), 0x64e7058: (0x4771f70, '6record'),
         0x64eb1a8: (0x4770c90, '6finish'), PANIC: (0x1680cab, 'panic_in_cleanup')}
SNAP_DEST = [
    NOW, 0x64e0fd8, NOW, SUB, 0x459010, 0x59ebeb0, *FLOATS, 0x459010,
    NOW, SUB, 0x59ebeb0, NOW, SUB, *FLOATS, NOW, SUB, *FLOATS, 0x459010,
    0x64e1028, 0x64e7058, 0x64eb1a8, UNLOCK, 0x4f30670, PANIC, 0x4f30670,
    0x4f30670, PANIC, 0x4f30670, UNLOCK, PANIC, 0x63f0a50, UNLOCK, PANIC,
]
CASES = {
    LIVE: (0x4fc08ab, SITES, 0x1313f58, 0x386e54, 128, DEST),
    STATE: (0x4fc2961, [0x4f27a48, 0x4f28216], 0x13140fc, 0x387018, 100, SNAP_DEST),
}
for va, (end, sites, _, _, n, dest) in CASES.items():
    counter.CASES[va] = end-va, sites[0], n, dest


def extract(path, va):
    rep.ROLES = {va: ROLES[va]}
    return rep.extract(path)[va]


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    rows = []
    offset = 0
    for i, (va, row) in enumerate(zip(CASES, records, strict=True)):
        end = CASES[va][0]
        require((row['start'], row['end']) == (va, end) and
                row['comparison']['relocation_qualified'], 'row')
        rows.append(dict(id=WINDOW_PREFIX + format(va, 'x'), component='node-runtime',
                         target='node115', source_kind='first-party clean-room rebuild',
                         label=f'Inner {ROLES[va]} greeting under shared lock ({hex(va)})',
                         boundary_basis='Two direct callers, unique complete FDE, STT_FUNC and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
                         source=dict(path=binary, encoding='binary', offset=offset, length=end-va,
                                     body_sha256=row['source_sha256'])))
        offset += end-va
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def check(image, cies, frames, va, source):
    end, sites, fde_va, lsda_va, n, dests = CASES[va]
    for pc in sites:
        require(image.read(pc, 5, '.text') == b'\xe8'+struct.pack('<i', va-pc-5), 'caller')
    frame, = [f for f in frames if f['start'] < end and f['end'] > va]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (va, end, fde_va, lsda_va), 'extent')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    # The snapshot object has four trailing DW_CFA_nop opcodes beyond the target.
    padding = bytes(4 if va == STATE else 0)
    require(len(fde) == len(native)+len(padding) and native[12:17] == fde[12:17] and
            native[21:]+padding == fde[21:], 'CFI')
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and
            image.read(frame['lsda'], n).hex() == source['lsda'], 'unwind')
    m = source['model']
    code = image.read(va, end-va, '.text')
    body = bytes.fromhex(m['body'])
    require(m['role'] == ROLES[va] and counter.qualified(code, va, m), 'body or operand')
    edges = []
    for f, r, dest in zip(m['fields'], source['relocations'], dests, strict=True):
        require(f['offset'] == r['offset'] and r['addend'] == f['addend'] == -4
                and r['width'] == 4 and r['kind'] == f['kind'] in (2, 4, 9), 'relocation')
        if 'bytes' in f:
            data = bytes.fromhex(f['bytes'])
            require(image.read(dest, len(data), '.rodata') == data, 'constant')
        elif dest == 0x64b7070:
            (role, address), = rep.readers.words(f['words'], dest, image)
            require('LOCK_LATCH' in role and address == 0x5a398a0 and
                    image.relative[dest] == address, 'TLS accessor')
            edges.append((role, address))
        elif dest == COPY:
            require(f['kind'] == 9 and image.imports[dest] == f['role'] == 'memcpy', 'import')
        elif dest in SLOTS:
            address, name = SLOTS[dest]
            require(f['kind'] == 9 and name in r['symbol'] and image.relative[dest] == address
                    and address in image.fdes, 'indirect call')
            edges.append((name, address))
        else:
            require(f['kind'] == 4 and (dest in image.fdes or dest == 0x63f0a50), 'direct call')
            edges.append((f['role'], dest))
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'] and comp['equal_non_relocation_bytes'] == end-va-4*len(dests), 'comparison')
    for i in range(len(code)):
        wrong = bytearray(code)
        wrong[i] ^= 1
        require(not counter.qualified(wrong, va, m), 'mutation')
    for wrong in [code[:-1], code+b'\0']:
        require(not counter.qualified(wrong, va, m), 'extent')
    print(hex(va), comp['raw_equal_bytes'], '/', len(body), 'raw,', len(dests), 'bound,',
          comp['equal_non_relocation_bytes'], 'unmasked, LSDA', n, 'extra CFI nops', len(padding),
          'rejected', len(code), 'flips + 2 lengths')
    return dict(start=va, end=end, callers=sites, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, operands=list(map(hex, dests)), edges=edges)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=4)
    p.add_argument('--controls', type=Path, nargs=5)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = rep.readers.Image()
    require(bp.digest(image.data) == rep.readers.SHA, 'node #115')
    print(rep.readers.SHA)
    cies, frames = counter.eh_frame_records(image.data)
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        paths = args.builds
        require(len({p.resolve() for p in paths}) == 4, 'independent build directories')
        sources = {}
        for i, va in enumerate(CASES):
            sources[va] = extract(paths[2*i], va)
            require(sources[va] == extract(paths[2*i+1], va), 'two builds')
        print('Two builds per profile agree')
    else:
        require(not args.write, 'need two builds')
        sources = {r['start']: r['source'] for r in json.loads(report.read_bytes())['records']}
    rows = [check(image, cies, frames, va, sources[va]) for va in CASES]
    bodies = b''.join(bytes.fromhex(row['source']['model']['body']) for row in rows)
    require(not args.write or args.controls, 'need controls')
    if args.controls:
        for variant, path in zip(('early', 'array', 'acquire', 'late', 'tail'), args.controls, strict=True):
            va = STATE if variant == 'tail' else LIVE
            alt = extract(path, va)
            data = bytes.fromhex(alt['model']['body'])
            print(variant, bp.digest(data), len(data))
            if variant == 'tail':
                require(len(data) == 1578 and alt['lsda'] != sources[va]['lsda'], 'extent control')
                continue
            body = bytes.fromhex(sources[va]['model']['body'])
            diff = [i for i, (a, b) in enumerate(zip(body, data, strict=True)) if a != b]
            print('Object differences', diff)
            require(bool(diff) == (variant in ('early', 'array')), 'variant')
            if not diff:
                check(image, cies, frames, va, alt)
            else:
                require(not counter.qualified(image.read(va, len(body)), va, alt['model']), 'control')
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=rows), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
