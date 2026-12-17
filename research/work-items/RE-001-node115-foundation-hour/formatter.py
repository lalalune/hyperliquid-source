"""Check the #115 integer conversion error formatter reached from calendar_hour."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-worker/verify.py'))
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
ERROR, UNIT, TABLE = 0x155c410, 0x15eb8a0, 0x64078f8
# Independent placement inputs for the two complete core sections. Offsets
# and relocation kinds must also agree with the Rust object's RELA records.
PLAN = {
    ERROR: (
        (35, 2, 0x467658, b'TryFromIntError'),
        (82, 2, 0x46e7c4, b'('),
        (110, 4, UNIT, None),
        (137, 2, 0x46e7c5, b'(\n'),
        (203, 2, TABLE, None),
        (223, 4, UNIT, None),
        (248, 2, 0x46e7c2, b',\n'),
        (271, 2, 0x46e84d, b')'),
    ),
    UNIT: ((6, 2, 0x46a2ce, b'()'), (17, 9, 0x64df720, None)),
}
PAD = ((24, 0x1686bd0, '9write_str'), (32, 0x1686b70, '10write_char'),
       (40, 0x168aa10, '9write_fmt'))


def verify(im, directory):
    index, symbols = worker['release']['inputs'](directory)
    relative = im.relative()
    require(relative[0x63fe860 + 24] == ERROR, 'conversion error Debug method')
    name, = [n for n in index if '15TryFromIntError' in n and '5Debug3fmt' in n]
    roots = {ERROR: name}
    supports, records = [], []
    unlinked, placed = bytearray(), bytearray()

    def extent(address, symbol):
        obj, section = index[symbol]
        source = obj.data[section]
        start, end = im.exact_fde(address)
        require(start == address and len(source) == end-start, 'formatter extent')
        target = read(im, start, end-start)
        masks = fields(obj, section)
        metrics = compare(source, target, masks)
        require(metrics['relocation_qualified'], 'formatter body')
        return obj, section, source, target, masks, metrics

    def support(address, symbol):
        _, _, source, target, masks, metrics = extent(address, symbol)
        supports.append(dict(start=address, end=address+len(source), symbol=symbol,
                             source_hex=source.hex(), target_body_sha256=digest(target),
                             relocations=masks, comparison=metrics))

    def adapter(label):
        obj, section, offset, size = symbols[label]
        require(offset == 0 and size == 48 and
                obj.data[section] == read(im, TABLE, size) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0),
                'PadAdapter layout')
        for (p, k, add, (method, _, val)), (slot, va, marker) in zip(
                obj.operands(section), PAD, strict=True):
            require((p, k, add, val) == (slot, 1, 0, 0) and relative[TABLE+p] == va and
                    '10PadAdapter' in method and marker in method, 'PadAdapter dispatch')
            support(va, method)

    for address, plan in PLAN.items():
        symbol = roots[address]
        obj, section, source, target, masks, metrics = extent(address, symbol)
        linked = bytearray(source)
        bindings = []
        for operand, (pos, kind, dest, literal) in zip(obj.operands(section), plan, strict=True):
            p, k, add, (label, sec, val) = operand
            require((p, k, add, val) == (pos, kind, -4, 0) and
                    source[p:p+4] == bytes(4), 'formatter relocation')
            if literal is not None:
                if sec:
                    value = obj.data[sec]
                else:
                    owner, key, start, size = symbols[label]
                    value = owner.data[key][start:start+size]
                require(value == literal == read(im, dest, len(literal)), 'formatter literal')
            elif dest == UNIT:
                require('as$u20$core..fmt..Debug' in label and
                        roots.setdefault(UNIT, label) == label, 'shared Debug callee')
            elif dest == TABLE:
                adapter(label)
            else:
                require('9Formatter3pad' in label and relative[dest] == 0x167fa70, 'pad GOT')
                support(relative[dest], label)
            struct.pack_into('<i', linked, p, dest + add - (address+p))
            bindings.append(dict(offset=p, kind=k, addend=add, destination=dest,
                                 symbol=label, literal_hex=literal.hex() if literal else None))
        require(linked == target, 'placed formatter')
        records.append(dict(start=address, end=address+len(source), symbol=symbol,
                            source_offset=len(placed), source_body_sha256=digest(linked),
                            unlinked_sha256=digest(source), target_body_sha256=digest(target),
                            comparison=metrics, bindings=bindings, unlinked_relocations=masks,
                            relocations=[]))
        unlinked.extend(source)
        placed.extend(linked)

    # The older HTTP template has the same name length and machine code.
    # Its predicted literal points at another copy of the same string.
    prior = HERE.parent / 'RE-002-i3929-vendor-peer-relocations'
    donor, = [r for r in json.loads((prior/'comparison.json').read_bytes())['records']
              if r['start'] == ERROR]
    off = donor['source_offset']
    previous = (prior/'placed.bin').read_bytes()[off:off+293]
    require(donor['target_body_sha256'] == records[0]['target_body_sha256'] and
            digest(previous) == donor['source_body_sha256'], 'prior comparison')
    masked = bytearray(placed[:293])
    masked[35:39] = bytes(4)
    require(masked == previous, 'prior unresolved displacement')
    pos = donor['rejected_offset']
    rejected = (prior/'rejected.bin').read_bytes()[pos:pos+293]
    require(digest(rejected) == donor['trial_sha256'], 'prior negative digest')
    other = ERROR + 39 + struct.unpack_from('<i', rejected, 35)[0]
    alternate = bytearray(placed[:293])
    struct.pack_into('<i', alternate, 35, other - ERROR - 39)
    require(other == 0x4645bb and read(im, other, 15) == b'TryFromIntError' and
            alternate == rejected and alternate != placed[:293], 'same-text redirect')
    require(len(placed) == 314 and len(supports) == 4, 'formatter count')
    print('Formatter inputs', summarize([r['comparison'] for r in records]))
    print('Four support bodies', summarize([r['comparison'] for r in supports]))
    print('Placed 314/314 bytes in two FDEs. Rejected duplicate text at', hex(other))
    return dict(records=records, support=supports, rejected_literal=other), unlinked, placed
