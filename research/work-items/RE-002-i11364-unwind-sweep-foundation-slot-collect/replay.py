"""Static replay of indexed slot and spot collectors used by node #115 map constructors."""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name('RE-002-i11364-unwind-sweep-foundation-readers') / 'replay.py'))
uc, require = shared['uc'], shared['require']
START, SIZE = 0x5b796b0, 544
LOCATION = 0x64bc368
PATH = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs'
# Role, .rela.dyn slot (None for E8), resolved destination. Offsets are object RELA fields.
ERROR = ('handle_error', 0x64df498, 0x141e264)
OVERFLOW = ('panic_const_add_overflow', 0x64df520, 0x1681da0)
SITE = ('enumerate', LOCATION, 0x4354fc)
LINK = {
    0x8e: ERROR,
    0xc1: ('_rjem_malloc', 0x64df480, 0x6355830),
    0x170: ('do_reserve_and_handle', None, 0x5963a10),
    0x1d1: SITE, 0x1d7: OVERFLOW,
    0x1de: SITE, 0x1e4: OVERFLOW,
    0x1f4: ERROR,
    0x214: ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    0x21c: ('_Unwind_Resume', None, 0x63f0a50),
}


SPOT = {0x236b1e0: (0x2cfd720, 0x2388be0, 0x231e050),
        0x5b78020: (0x4d55950, 0x51364e0, 0x5963a10)}
SIZES = {**dict.fromkeys(SPOT, 795), START: SIZE}
WEI = ('wei', 0x6487478, 0x43f393)
EVENT = ('overflow_event', 0x64e4ea8, 0x4524e40)


def links(start):
    if start == START:
        return LINK
    _, tree, reserve = SPOT[start]
    step = ('btree..map..Iter', None, tree)
    return {0x79: step, 0x9f: WEI, 0xaa: EVENT, 0x11a: ERROR, 0x128: LINK[0xc1],
            0x1e1: ('do_reserve_and_handle', None, reserve), 0x254: step,
            0x278: WEI, 0x27e: EVENT, 0x2f1: ERROR, 0x30f: LINK[0x214], 0x317: LINK[0x21c]}


def location(obj, section, at):
    data = obj.section(section)[at:at+24]
    require(len(data) == 24 and data[:8] == bytes(8), 'location record')
    length, line, col = struct.unpack_from('<QII', data, 8)
    kind, idx, add = obj.relocations(section)[at]
    _, _, file_section, offset, _ = obj.syms[idx]
    pos = offset + add
    require(kind == 1 and pos >= 0, 'absolute filename relocation')
    name = obj.section(file_section)[pos:pos+length]
    require(len(name) == length, 'filename extent')
    return [name.decode(), line, col]


def extract_one(directory, start):
    found = []
    objects = [uc.Object(path.read_bytes()) for path in sorted(directory.glob('m.p.p.*.rcgu.o.rcgu.o'))]
    # ThinLTO can define the diagnostic record in a sibling codegen unit.
    for obj in objects:
        for symbols, section, pos, size in obj.functions():
            if size != SIZES[start] or len(symbols) != 1:
                continue
            if start == START and symbols != ['collect_active']:
                continue
            if start in SPOT and 'SpecFromIterNested' not in symbols[0]:
                continue
            raw, _ = obj.body(section, pos, size)
            frame = obj.frame(section, pos)
            fields, names, sites = [], [], []
            for at, (kind, idx, add) in sorted(obj.relocations(section).items()):
                if pos <= at < pos+size:
                    require(add == -4, 'unexpected addend')
                    name, _, sec, val, _ = obj.syms[idx]
                    fields.append([at-pos, kind])
                    if kind != 2:
                        names.append(obj.text(name))
                        continue
                    names.append('enumerate' if start == START else 'wei')
                    if sec:
                        sites.append(location(obj, sec, val))
                    else:
                        site, = [location(unit, sh, off) for unit in objects
                                 for symbol, _, sh, off, n in unit.syms
                                 if n == 24 and sh and unit.text(symbol) == obj.text(name)]
                        sites.append(site)
            found.append(dict(start=start, symbol=symbols[0], packet=HERE.name,
                              body=raw.hex(), relocations=fields, names=names, sites=sites,
                              frame={k: v.hex() if isinstance(v, bytes) else v
                                     for k, v in frame.items() if k in uc.FIELDS},
                              record=shared['ledger'].frame_digest(frame)))
    require(len(found) == 1, 'expected one complete collector')
    return found[0]


def extract(directory):
    return dict(target_sha256=uc.SHA256, records=[
        extract_one(directory if a == START else directory / 'spot', a) for a in SIZES])


def place(row, slots):
    start = row['start']
    require(start in SIZES and row['packet'] == HERE.name, 'collector identity')
    fields = links(start)
    if start == START:
        require(row['symbol'] == 'collect_active', 'slot symbol')
        require(row['sites'] == [[PATH, 82, 9]] * 2, 'enumerate location')
    else:
        require('SpecFromIterNested' in row['symbol'], 'spot symbol')
        require(row['sites'] == [['probe/spot.rs', 53, 18]] * 2, 'subtraction location')
    raw = bytearray.fromhex(row['body'])
    require(len(raw) == SIZES[start] and len(row['relocations']) == len(row['names']) == len(fields), 'extent')
    for offset, field, name in zip(fields, row['relocations'], row['names'], strict=True):
        role, slot, target = fields[offset]
        if role in ('enumerate', 'wei'):
            kind, prefix = 2, b'\x48\x8d\x3d' if role == 'enumerate' else b'\x48\x8d\x35'
        else:
            kind, prefix = (4, b'\xe8') if slot is None else (9, b'\xff\x15')
        require(field == [offset, kind] and role in name, 'compiler reference')
        require(raw[offset-len(prefix):offset] == prefix and raw[offset:offset+4] == bytes(4),
                'opcode or displacement')
        if slot is not None:
            require(slots.get(slot) == hex(target), 'slot binding')
        struct.pack_into('<i', raw, offset, (slot or target) - (start + offset + 4))
    return bytes(raw)


def compare(doc, target):
    require(doc['target_sha256'] == uc.SHA256, 'target digest')
    rows = doc['records']
    require([row['start'] for row in rows] == list(SIZES), 'collector set')
    require(all(rows[0][key] == rows[1][key] for key in rows[0] if key != 'start'), 'spot copies')
    calls = [(0x4d54360, 40, START), (0x4d55040, 40, START)]
    for start, (user, _, _) in SPOT.items():
        calls.append((user, 70, start))
    for user, offset, start in calls:
        call = target.body(user+offset-1, 5)
        require(call[0] == 0xe8 and user+offset+4+struct.unpack_from('<i', call, 1)[0] == start,
                'map caller')
    for (_, slot, addr), file, line, column in [(SITE, PATH, 82, 9), (WEI, 'l1/src/qtys/impl_wei.rs', 6, 1)]:
        rec = target._offset('.data.rel.ro', slot)
        name = target._offset('.rodata', addr)
        require(struct.unpack_from('<QQII', target.data, rec) == (0, len(file), line, column)
                and target.data[name:name+len(file)] == file.encode(), 'target location')
    bodies = []
    for row in rows:
        start = row['start']
        placed = place(row, target.slots)
        require(placed == target.body(start, SIZES[start]), 'placed body')
        bodies.append(placed)
    return b''.join(bodies), shared['check'](rows, target, SIZES)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects, 'writing requires a fresh object')
    path = HERE / 'records.json'
    doc = extract(args.objects) if args.objects else json.loads(path.read_bytes())
    placed, text = compare(doc, uc.load_target())
    for file, data in [(path, (json.dumps(doc, indent=2)+'\n').encode()),
                       (HERE/'placed.bin', placed), (HERE/'results.tsv', text.encode())]:
        if args.write:
            file.write_bytes(data)
        require(file.read_bytes() == data, file.name)
    print('Linux x86-64 node #115', uc.SHA256, flush=True)
    print('0x236b1e0 and 0x5b78020, each 6 GOT calls, 4 direct calls, 2 locations, 795 bytes equal, exact unwind', flush=True)
    print('0x5b796b0, 2 callers, 6 GOT calls, 2 direct calls, 2 locations, 544 bytes equal, exact unwind', flush=True)
    print('Placed SHA-256', sha256(placed).hexdigest(), flush=True)
