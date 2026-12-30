"""RE-012 #3927. Follow the Arc slow drop from replica state to the shared greeting."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-012-node115-replica-counter-5648a30')
spec = importlib.util.spec_from_file_location('replica', BASE / 'census.py')
replica = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replica)
READERS = {va: replica.ROLES[va] for va in [replica.STATE, replica.LIVE, replica.DROP_STATE,
                                           replica.DROP_LIVE, replica.BOOK]}
counter, require, bp = replica.counter, replica.require, replica.bp
ARC, MESSAGE, PAIR, SIDE = 0x5a8b8e0, 0x5a50710, 0x5a5c000, 0x5a3f760
WINDOW_PREFIX = 'node115-i3927-replica-arc-'
ROLES = {ARC: '<Arc<Live>>::drop_slow', MESSAGE: 'drop_in_place::<Live>',
         PAIR: 'drop_in_place::<Book>', SIDE: replica.ROLES[replica.SIDE]}
CASES = {
    ARC: (100, None, 12, [MESSAGE, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    MESSAGE: (166, 0x5a8b8eb, 0, [0x64df4a0, PAIR, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    PAIR: (362, None, 36, [0x64df4a0, 0x51dda90, 0x64df4a0, 0x51dda90,
                           SIDE, 0x63f0a50, 0x64df4c0]),
    SIDE: (171, 0x5a5c157, 0, [0x64df4a0, 0x51dda90]),
}
replica.SIDE = SIDE
replica.ROLES = ROLES
counter.CASES.update(CASES)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    row = records[0]
    require(row['start'] == ARC and row['end'] == ARC + 100 and
            row['comparison']['relocation_qualified'], 'Arc extent')
    item = dict(id=WINDOW_PREFIX + '5a8b8e0', component='node-runtime', target='node115',
                dependency='rust-alloc', source_kind='sysroot-crate rebuild',
                label='alloc::sync::Arc<replica greeting>::drop_slow (0x5a8b8e0)',
                boundary_basis='Replica cleanup GOT slot, full FDE, object STT_FUNC, CFI and LSDA',
                start=ARC, end=ARC + 100, target_body_sha256=row['target_sha256'], evidence=report,
                relocations=dict(path=report, pointer=['records', 0, 'source', 'relocations']),
                source=dict(path=binary, encoding='binary', offset=0, length=100,
                            body_sha256=row['source_sha256']))
    return dict(windows=[item], evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--readers', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = replica.readers.Image()
    require(bp.digest(image.data) == replica.readers.SHA, 'target digest')
    print(replica.readers.SHA)
    cies, frames = counter.eh_frame_records(image.data)
    slots = {0x64e5be0: ARC, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    require(all(image.relative[k] == v for k, v in slots.items()), 'GOT binding')
    require(image.read(0x562bc33, 6) == b'\xff\x15' + struct.pack('<i', 0x64e5be0 - 0x562bc39),
            'snapshot cleanup slot')
    require(image.read(0x5a50762, 5) == b'\xe9' + struct.pack('<i', PAIR - 0x5a50767),
            'message tail jump')
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        a, b = args.builds
        models = replica.extract(a)
        require(a.resolve() != b.resolve() and models == replica.extract(b), 'build drift')
        print('Two builds agree')
    else:
        require(not args.write, 'supply both builds')
        models = {row['start']: row['source'] for row in json.loads(report.read_bytes())['records']}
    if args.builds:
        require(args.readers, 'supply two reader builds')
        a, b = args.readers
        replica.ROLES = READERS
        other = replica.extract(a)
        require(a.resolve() != b.resolve() and other == replica.extract(b), 'reader drift')
        models.update(other)
        print('Two reader builds agree')
        replica.ROLES = {ARC: ROLES[ARC]}
        m = replica.extract(a)[ARC]['model']
        require(m == replica.extract(b)[ARC]['model'], 'control drift')
        require(len(m['body']) == 595 * 2 and not replica.readers.maps.same(m, image.read(ARC, 100)),
                'CGU control')
        print('Rejected 4 CGUs, 595 vs 100', bp.digest(bytes.fromhex(m['body'])))
    replica.callers(image)
    rows = [counter.check(image, cies, frames, va, models[va])
            for va in [*CASES, *READERS] if va != replica.STATE]
    # The state reader is last in its object. Keep its four additional CFI nops.
    reference = json.loads((BASE / 'census.json').read_bytes())['records']
    prior = reference[0]
    state = models[replica.STATE]
    old = prior['source']
    counter.check(image, cies, frames, replica.STATE, old)
    require(state['model'] == old['model'] and state['lsda'] == old['lsda']
            and state['fde'][24:] == old['fde'][24:] + '00000000'
            and len(bytes.fromhex(state['fde'])) == 88, 'state code or unwind drift')
    for field, original in zip(state['relocations'], old['relocations'], strict=True):
        require(all(field[k] == original[k] for k in ('offset', 'width', 'kind', 'addend')),
                'state relocation drift')
    rows.append(dict(prior, source=state, extra_source_cfi_nops=4))
    for row in rows:
        for role, va in row['edges']:
            if va in models:
                require(role == models[va]['model']['role'], 'inconsistent callee')
    for row, twin in zip(rows[1:4], [0x5638bd0, 0x5644040, 0x5624e60], strict=True):
        source = row['source']['model']
        other, = [r for r in reference if r['start'] == twin]
        require(source['body'] == other['source']['model']['body'], 'twin code')
        require(replica.readers.maps.same(source, image.read(twin, image.fdes[twin]-twin)),
                'twin outside fields')
    payload = json.dumps(dict(target_sha256=replica.readers.SHA, slots=slots, records=rows), indent=2) + '\n'
    bodies = b''.join(bytes.fromhex(r['source']['model']['body']) for r in rows)
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
