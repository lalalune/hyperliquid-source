"""RE-001 #3906 and RE-002 #11364. Place the borrowed L1Map collector from its Rust object."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name('RE-006-node115-orderbook-ref-rows-map-2cfddf0')
shared = runpy.run_path(str(HERE.with_name('RE-002-i11364-unwind-sweep-foundation-readers') / 'replay.py'))
uc, require = shared['uc'], shared['require']
START, SIZE = 0x2cfddf0, 780


def inputs():
    doc = json.loads((OLD / 'census.json').read_bytes())
    require(doc['node_sha256'] == uc.SHA256, 'digest')
    r, = doc['records']
    require((r['start'], r['end']) == (START, START + SIZE), 'extent')
    raw = (OLD / 'bodies.bin').read_bytes()[r['source_offset']:][:SIZE]
    require(sha256(raw).hexdigest() == r['source_body_sha256'], 'compiler body')
    return r, raw


def extract(directory, source, raw):
    records = []
    for path in sorted(directory.glob('main.maps.*.rcgu.o')):
        obj = uc.Object(path.read_bytes())
        for names, section, pos, n in obj.functions():
            if n != SIZE or obj.body(section, pos, n)[0] != raw:
                continue
            require(len(names) == 1 and names[0][:-20] == source['symbol'], 'symbol')
            fields = sorted([at-pos, kind] for at, (kind, _, addend) in obj.relocations(section).items()
                            if pos <= at < pos+n and addend == -4)
            frame = obj.frame(section, pos)
            records.append(dict(start=START, packet=OLD.name, symbol=source['symbol'], body=raw.hex(),
                                relocations=fields, record=shared['ledger'].frame_digest(frame),
                                frame={k: v.hex() if isinstance(v, bytes) else v
                                       for k, v in frame.items() if k in uc.FIELDS}))
    require(len(records) == 1, 'expected a unique compiler symbol')
    return dict(target_sha256=uc.SHA256, records=records)


def place(raw, source, row):
    require(row['body'] == raw.hex() and len(raw) == SIZE and row['packet'] == OLD.name
            and row['symbol'] == source['symbol'], 'source or symbol')
    fields = source['relocations']
    require(len(fields) == len(source['referents']) == 9 and
            [[f['offset'], f['kind']] for f in fields] == row['relocations'], 'RELA sites')
    result = bytearray(raw)
    end = 0
    for f, ref in zip(fields, source['referents'], strict=True):
        p, kind = f['offset'], f['kind']
        require(int(ref['offset'], 16) == p and f['width'] == 4 and f['addend'] == -4,
                'field identity')
        require(end <= p <= SIZE - 4 and raw[p:p+4] == bytes(4), 'field bounds')
        if kind == 9:
            require(raw[p-2:p] == b'\xff\x15' and 'slot' in ref, 'GOT call')
            dest = int(ref['slot'], 16)
        else:
            require(kind == 4 and raw[p-1] == 0xe8 and 'slot' not in ref, 'direct call')
            dest = int(ref['node'], 16)
        end = p+4
        struct.pack_into('<i', result, p, dest - (START+end))
    return bytes(result)


def compare(source, raw, doc):
    require(doc['target_sha256'] == uc.SHA256, 'wrong target')
    row, = doc['records']
    placed = place(raw, source, row)
    node = runpy.run_path(str(OLD / 'verify.py'))['Node']()
    for ref in source['referents']:
        if 'slot' in ref:
            require(node.slots[int(ref['slot'], 16)] == int(ref['node'], 16), 'GOT binding')
    require(node.end(START) == START + SIZE and node.read(START, SIZE) == placed, 'linked bytes')
    text = shared['check']([row], uc.load_target(), {START: SIZE})
    return placed, text


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--objects', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(not args.write or args.objects, 'writing requires rebuilt objects')
    source, body = inputs()
    path = HERE / 'records.json'
    doc = extract(args.objects, source, body) if args.objects else json.loads(path.read_bytes())
    placed, text = compare(source, body, doc)
    for file, data in [(path, (json.dumps(doc, indent=2)+'\n').encode()),
                       (HERE/'placed.bin', placed), (HERE/'results.tsv', text.encode())]:
        if args.write:
            file.write_bytes(data)
        require(file.read_bytes() == data, file.name)
    print('Linux x86-64 node #115', uc.SHA256, flush=True)
    print('0x2cfddf0, 5 GOT and 4 direct calls, 780 bytes equal, exact unwind', sha256(placed).hexdigest(), flush=True)
