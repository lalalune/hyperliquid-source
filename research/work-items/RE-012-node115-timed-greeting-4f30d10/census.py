"""Static RE-012 #3927 comparison of the timed result and the two reader probes."""
import argparse
import json
from pathlib import Path
import importlib.util
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location('replica', Path("research/work-items/RE-012-node115-replica-counter-5648a30") / 'census.py')
rep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rep)
bp, require, counter = rep.bp, rep.require, rep.counter
TIMED, VALUE, PAIR = 0x4f30d10, 0x4f34450, 0x4f2d8c0
LIVE, STATE, DROP = 0x4fc0160, 0x4fc2330, 0x4f30670
WINDOW_PREFIX = 'node115-i3927-timed-greeting-'
rep.ROLES = {TIMED: 'drop_in_place::<(f64, f64, (Live, Option<f64>))>',
             VALUE: 'drop_in_place::<Live>', PAIR: 'drop_in_place::<(Live, Option<f64>)>',
             DROP: 'drop_in_place::<Snapshot>', LIVE: 'live', STATE: 'snapshot'}
for va, size, site in [(TIMED, 44, 0x4fc07f7), (VALUE, 43, 0x4fc0812), (PAIR, 43, 0x4fc0872)]:
    counter.CASES[va] = size, site, 0, [0x64df4a0, 0x4f33bb0]


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    row = records[0]
    require(row['start'] == TIMED and row['end'] == TIMED + 44 and
            row['comparison']['relocation_qualified'], 'timed cleanup')
    item = dict(id=WINDOW_PREFIX + '4f30d10', component='node-runtime', target='node115',
                dependency='rust-core', source_kind='sysroot-crate rebuild',
                label='drop_in_place of timed live greeting (0x4f30d10)',
                boundary_basis='Reader cleanup call, unique complete FDE, object STT_FUNC and CFI',
                start=TIMED, end=TIMED + 44, target_body_sha256=row['target_sha256'], evidence=report,
                relocations=dict(path=report, pointer=['records', 0, 'source', 'relocations']),
                source=dict(path=binary, encoding='binary', offset=0, length=44,
                            body_sha256=row['source_sha256']))
    return dict(windows=[item], evidence_sha256={binary: bodies_sha, report: census_sha})


def live_difference(src, code, frame, image):
    # Retain original offsets for both instruction streams. One memcpy operand
    # moves by seven bytes. Never use its object offset as a target mask.
    model = src['model']
    body = bytes.fromhex(model['body'])
    require(len(code) == len(body) == 1867, 'live extent')
    source = bytearray(body)
    target = bytearray(code)
    operands = []
    fields = model['fields']
    require(len(fields) == 51, 'field count')
    for f, rel in zip(fields, src['relocations'], strict=True):
        a = f['offset']
        require(a == rel['offset'] and f['kind'] == rel['kind'] in (2, 4, 9)
                and rel['width'] == 4 and f['addend'] == rel['addend'] == -4, 'relocation')
        b = a - 7 if a == 809 else a
        dest = LIVE + b + 4 + struct.unpack_from('<i', code, b)[0]
        if 'bytes' in f:
            literal = bytes.fromhex(f['bytes'])
            require(image.read(dest, len(literal)) == literal, 'literal')
        if dest in rep.ROLES:
            require(rep.ROLES[dest] == f['role'], 'cleanup type')
        if a == 809:
            require(dest == 0x64df508 and f['role'] == 'memcpy', 'shifted copy')
        operands.append([a, b, hex(dest)])
        source[a:a+4] = bytes(4)
        target[b:b+4] = bytes(4)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def decode(buf):
        ins = list(md.disasm(bytes(buf), 0))
        require(len(ins) == 350 and sum(i.size for i in ins) == len(buf), 'decode')
        return ins
    left, right = decode(source), decode(target)
    order = list(range(350))
    for a, b in [(76, 74), (138, 136), (142, 146), (255, 256)]:
        order.insert(b-1, order.pop(a-1))
    moved = []
    for pos, idx in enumerate(order):
        a, b = left[idx], right[pos]
        require(a.bytes == b.bytes, 'unexpected instruction difference')
        if idx != pos:
            moved.append([a.address, b.address, a.mnemonic, a.op_str])
    for a, b, _ in operands:
        i, = [idx for idx, x in enumerate(left) if x.address <= a and x.address+x.size == a+4]
        require(right[order.index(i)].address - left[i].address == b-a, 'field position')
    fde = rep.record(image.read(frame['fde'], 128), 0)
    obj = bytes.fromhex(src['fde'])
    require(fde[:4] == obj[:4] and fde[12:17] == obj[12:17] and fde[21:] == obj[21:], 'CFI')
    lsda = image.read(frame['lsda'], 128)
    diff = [i for i, (a, b) in enumerate(zip(lsda, bytes.fromhex(src['lsda']), strict=True)) if a != b]
    raw = sum(a == b for a, b in zip(body, code, strict=True))
    require(raw < len(body), 'unexpected raw match')
    require(not diff, "live LSDA drift")
    print('Live raw', raw, '/', len(code), '51 field pairs, four instruction moves, LSDA offsets', diff)
    return dict(raw_equal_bytes=raw, field_pairs=operands, reordered=moved, target_lsda=lsda.hex(),
                lsda_differences=diff, target_fde=fde.hex())


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--controls', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = rep.readers.Image()
    require(bp.digest(image.data) == rep.readers.SHA, 'node #115')
    print(rep.readers.SHA)
    report, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        a, b = args.builds
        models = rep.extract(a)
        require(a.resolve() != b.resolve() and models == rep.extract(b), 'two builds')
        print('Two builds agree')
    else:
        require(not args.write, 'need two builds')
        models = {r['start']: r['source'] for r in json.loads(report.read_bytes())['records']}
    require(not args.write or args.controls, 'need controls')
    if args.controls:
        rep.ROLES = {LIVE: 'live'}
        for path, n in zip(args.controls, (1874, 1867), strict=True):
            m = rep.extract(path)[LIVE]['model']
            require(len(m['body']) == n*2 and m['body'] != models[LIVE]['model']['body']
                    and not rep.readers.maps.same(m, image.read(LIVE, 1867)), 'control')
            print('Rejected', n, bp.digest(bytes.fromhex(m['body'])))
        rep.ROLES = {va: s['model']['role'] for va, s in models.items()}
    slots = {0x64e0fd8: 0x5bb1a60, 0x64e0fe8: 0x5bb2110, 0x64e1028: 0x1562120,
             0x64e7058: 0x4771f70, 0x64eb1a8: 0x4770c90, 0x64df4a0: 0x635de30,
             0x64df4c0: 0x1680cab}
    require(all(image.relative[k] == v for k, v in slots.items()), 'slot')
    sites = {LIVE: [0x4f24af8, 0x4f252c6], STATE: [0x4f27a48, 0x4f28216],
             VALUE: [0x4fc085a], DROP: [0x4fc28b4, 0x4fc28cc, 0x4fc28db, 0x4fc28f0]}
    for va, calls in sites.items():
        for pc in calls:
            require(image.read(pc, 5) == b'\xe8'+struct.pack('<i', va-pc-5), 'call')
    cies, frames = counter.eh_frame_records(image.data)
    rows = [counter.check(image, cies, frames, va, models[va]) for va in (TIMED, VALUE, PAIR)]
    for va, n, built in [(LIVE, 1867, 1867), (STATE, 1585, 1576), (DROP, 110, 98)]:
        frame, = [f for f in frames if f['start'] < va+n and f['end'] > va]
        require((frame['start'],frame['end']) == (va, va+n), 'unique extent')
        code = image.read(va, n, '.text')
        src = models[va]
        body = bytes.fromhex(src['model']['body'])
        require(len(body) == built and not rep.readers.maps.same(src['model'], code), 'negative')
        print(hex(va), 'unmatched', len(body), '/', n)
        rows.append(dict(start=va, end=va+n, frame=frame, source=src,
                         target_sha256=bp.digest(code), source_sha256=bp.digest(body),
                         diagnostic=live_difference(src, code, frame, image) if va == LIVE else None))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, slots=slots, callers=sites, records=rows), indent=2)+'\n'
    bodies = b''.join(bytes.fromhex(r['source']['model']['body']) for r in rows)
    if args.write:
        report.write_text(payload)
        binary.write_bytes(bodies)
    require(report.read_text() == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
