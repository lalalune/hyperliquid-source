"""RE-007 #3916. Predict tree demotion targets from insert and sibling calls."""
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-001-node115-alt-l1map-rows')
import rebuild as rows


def direct(code, start, offset):
    assert code[offset-1] == 232
    dest = start + offset + 4 + struct.unpack_from('<i', code, offset)[0]
    print('call', hex(start+offset-1), code[offset-1:offset+4].hex(), hex(dest))
    return dest


def link(start, code, fields, binds):
    data = bytearray(code)
    for field in fields:
        offset = field['offset']
        assert field['addend'] == -4 and field['kind'] in (4, 9)
        assert data[offset:offset+4] == bytes(4)
        struct.pack_into('<i', data, offset, binds[field['symbol']]-4-start-offset)
    return data


def main():
    target = rows.insert.Target()
    print('RE-007 #3916 node115', rows.insert.SHA)
    index = json.loads((rows.HERE / 'records.json').read_bytes())
    assert index['target_sha256'] == rows.insert.SHA
    fn = index['functions'][9]
    entry = rows.functions(Path(sys.argv[1]))[fn['symbol']]
    code, fields, table = rows.describe(entry)
    assert code == entry[0] and len(code) == 641 and len(fields) == 14
    assert fields == fn['relocations'] and table.hex() == fn['exception_table']
    print(fn['symbol'], sha256(code).hexdigest(), fields, table.hex())
    dying, = {f['symbol'] for f in fields if 'dying_next' in f['symbol']}
    for caller, sibling, other in [(0x2dbefa0, 0x234ef20, 0x5b77ca0),
                                   (0x4dd3d10, 0x5b77ca0, 0x234ef20)]:
        outer = target.body(caller)
        gate = outer[40:74]
        assert gate.hex() == '4c8b37488b47184c89f148f7d90f90c14883f8200f92c220ca80fa010f8521010000'
        print('tree and unsigned length below', gate[19], hex(caller+40), gate.hex())
        start = direct(outer, caller, 202)
        dest = direct(outer, caller, 327)
        assert direct(outer, caller, 759) == dest
        assert len(target.body(dest)) == 938
        print('iterator', hex(dest), sha256(target.body(dest)).hexdigest())
        for peer in [other, sibling]:
            _, refs = rows.compare(target, peer, code, fields, table)
            mapping = {}
            for row, ref in zip(fields, refs, strict=True):
                address = int(ref.get('slot', ref['destination']), 16)
                assert mapping.setdefault(row['symbol'], address) == address
            print('peer', hex(peer), refs)
            if peer == other:
                wrong = mapping
                continue
            assert mapping[dying] == dest
            placed = link(start, code, fields, mapping)
            print('predict', hex(start), sha256(placed).hexdigest(), placed.hex())
            body, actual = rows.compare(target, start, code, fields, table)
            assert placed == body
            print('equal', hex(start), hex(start+len(body)), sha256(body).hexdigest(), actual)
            print('raw differences', [i for i,b in enumerate(code) if b != body[i]])
            for sym in sorted(mapping):
                altered = dict(mapping)
                altered[sym] = wrong[sym] if wrong[sym] != mapping[sym] else mapping[sym]+8
                rejected = link(start, code, fields, altered)
                bad = [i for i,b in enumerate(rejected) if b != body[i]]
                assert bad
                print('reject', sym, hex(altered[sym]), bad)


if __name__ == '__main__':
    main()
