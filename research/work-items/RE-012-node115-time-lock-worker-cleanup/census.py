"""RE-012 #3927. Compare both levels of the worker's temporary path cleanup."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-node-time-lock-directory/listing'))
from listing import GOT, RESUME, c, controls, digest, operands, reject, require, symbol

WINDOW_PREFIX = 'node115-time-lock-worker-cleanup-'
WORKER, PAIR, OPT = 0x5a35f50, 0x5a51980, 0x5a515f0
REMOVE, FREE, PANIC = 0x64e0a28, 0x64df4a0, 0x64df4c0
SLOTS = {REMOVE: (0x1502b80, '7backend6remove'), FREE: GOT[FREE], PANIC: GOT[PANIC]}
SIZES = {PAIR: 243, OPT: 124}


class Units:
    def __init__(self, folder):
        self.folder = folder

    def glob(self, pattern):
        path, = sorted(self.folder.glob('worker.worker.*.rcgu.o'))
        return [path]


def caller(m, frames):
    require(frames[WORKER]['end'] == 0x5a39623, 'worker boundary')
    body = m.read(WORKER, frames[WORKER]['end'] - WORKER)
    sites = {}
    for pc, offset, dst in [(0x5a39007, 0x178, OPT), (0x5a392d8, 0x178, OPT),
                            (0x5a39610, 0x160, PAIR)]:
        raw = m.read(pc - 8, 13)
        require(raw[:4] == bytes.fromhex('488dbc24') and raw[8] == 0xe8 and
                int.from_bytes(raw[4:8], 'little') == offset and
                pc + 5 + int.from_bytes(raw[9:], 'little', signed=True) == dst, 'worker edge')
        sites[pc] = dict(bytes=raw.hex(), stack=offset, target=dst)
    require(m.read(0x5a39615, 4) == bytes.fromhex('4889dfe8') and
            0x5a3961d + int.from_bytes(m.read(0x5a39619, 4), 'little', signed=True) == RESUME,
            'resume')
    return dict(frame=frames[WORKER], sha256=digest(body), sites=sites)


def compare(folder, m, eh, frames):
    o = c.Objects(Units(folder))
    names = {PAIR: o.find('drop_in_place', 'worker..Pending'),
             OPT: o.find('drop_in_place', 'Option', 'worker..Temp'), RESUME: '_Unwind_Resume'}
    records, bodies = [], bytearray()
    for va, length in SIZES.items():
        e, idx, code = o.text(names[va])
        native = m.read(va, length)
        refs, links = operands(native, va), o.links(e, idx)
        require(len(code) == length and refs.keys() == links.keys(), 'extent and fields')
        controls(code, va, refs, native)
        edges, relocs = [], []
        for p, (kind, add, s) in sorted(links.items()):
            dst, label = refs[p], symbol(e, s)
            require(add == -4, 'RELA addend')
            if kind == 9:
                dest, role = SLOTS[dst]
                require(role in label and m.relative[dst] == dest, 'GOT binding')
            else:
                require(kind == 4 and dst in (OPT, RESUME) and names[dst] == label, 'direct edge')
            edges.append([p, label, dst])
            relocs.append(dict(offset=p, width=4, kind=kind, addend=add))
        if va == PAIR:
            require(refs[32] == refs[102] == REMOVE and refs[225] == OPT, 'pair bindings')
            reject(lambda: c.place(code, va, {**refs, 225: 0x15393c0}.items(), native))
        else:
            require(refs[36] == REMOVE and refs[80] == FREE, 'optional bindings')
        records.append(dict(start=va, end=va+length, symbol=names[va], edges=edges,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target=native.hex(), target_body_sha256=digest(native),
                            relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                            unwind=c.metadata(o, e, idx, code, m, eh, frames, va)))
        bodies.extend(code)
    return records, bytes(bodies)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'two builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in entries}
    for va, length in {WORKER: 14035, **SIZES}.items():
        rows = [r for r in entries if r['start'] < va+length and r['end'] > va]
        require(rows == [frames[va]] and frames[va]['end'] == va+length, 'complete FDE')
    records, bodies = compare(args.first, m, eh, frames)
    require((records, bodies) == compare(args.second, m, eh, frames), 'repeatability')
    doc = dict(target_sha256=sha, worker=caller(m, frames), records=records,
               got={slot: m.relative[slot] for slot in SLOTS})
    raw = (json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode()
    print('RE-012 #3927 Linux x86-64 node #115', sha)
    for name, data in [('census.json', raw), ('bodies.bin', bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'replay ' + name)
        print(name, digest(data))
    for row in records:
        print(hex(row['start']), 'raw equal', row['raw_equal'], 'fields', len(row['edges']),
              'placed', row['end']-row['start'])


if __name__ == '__main__':
    main()


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT)
    code, evidence = [str(rel / name) for name in ('bodies.bin', 'census.json')]
    row, helper = records
    require(row['start'] == PAIR and row['end'] == PAIR + 243 and helper['start'] == OPT
            and len(row['relocations']) == 10, 'pair and optional cleanup')
    window = dict(
        id=WINDOW_PREFIX + format(PAIR, 'x'),
        label='Time-lock worker paired temporary path cleanup (0x5a51980)',
        component='node-runtime', target='node115', start=PAIR, end=row['end'],
        target_body_sha256=row['target_body_sha256'],
        source=dict(path=code, offset=row['source_offset'], length=243, encoding='binary',
                    body_sha256=row['source_body_sha256']),
        source_kind='first-party clean-room rebuild',
        boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})
