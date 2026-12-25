"""Static #115 oracle cap demotion exception routes. MIT."""
import struct
import sys
from hashlib import sha256
from pathlib import Path
import capstone

sys.path.insert(0, 'research/work-items/RE-001-node115-alt-l1map-rows')
import rebuild as rows


def routes(table):
    # These two LSDAs omit LPStart and use ULEB128 call-site fields.
    assert table[:4] == bytes.fromhex('ff9b3901')
    pos = 5
    end = pos + table[4]

    def number():
        nonlocal pos
        n = shift = 0
        while pos < end:
            b = table[pos]
            pos += 1
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7
        raise ValueError('truncated call-site entry')

    result = []
    while pos < end:
        start, size, pad, action = (number() for _ in range(4))
        result.append((start, start+size, pad, action))
    assert table[end:end+2] == b'\x7f\0'
    return result


def check(t, start, fn, reserve, iterator):
    code, fields, table = rows.describe(fn)
    body, refs = rows.compare(t, start, code, fields, table)
    lsda = t.fdes[start]['lsda']
    print('FDE', hex(start), hex(start+len(body)), sha256(body).hexdigest(),
          'LSDA', hex(lsda), table.hex())
    expected = [(52, 58, 592, 0), (272, 283, 510, 0), (368, 379, 505, 0),
                (424, 447, 462, 0), (478, 489, 499, 1), (528, 539, 586, 1),
                (539, 608, 0, 0), (608, 619, 635, 1), (619, 641, 0, 0)]
    assert routes(table) == expected
    print('ranges', expected)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address-start: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == len(body) == 641
    calls = {i: j for i, j in ins.items() if j.mnemonic == 'call'}
    assert len(calls) == len(refs) == 14
    for (at, i), ref in zip(calls.items(), refs, strict=True):
        assert at+i.size-4 == ref['offset']
        print('call', at, i.bytes.hex(), ref)
    targets = {at: int(r['destination'], 16) for at, r in zip(calls, refs)}
    assert targets == {52: 0x141e264, 74: 0x6355830, 442: reserve, 572: 0x635de30,
                       581: 0x63f0a50, 630: 0x63f0a50,
                       **dict.fromkeys([278, 374, 484, 534, 614], iterator),
                       **dict.fromkeys([499, 586, 635], 0x1680cab)}
    assert t.plt_import(targets[581]) == '_Unwind_Resume'
    for lo, hi, pad, action in expected:
        assert lo in ins and (hi == 641 or hi in ins)
        if pad:
            call, = [x for x in calls if lo <= x < hi]
            assert pad in ins and (not action or targets[pad] == 0x1680cab)
            print('throw', call, 'pad', pad, 'action', action)
    for at, i in ins.items():
        if at >= 424 or at in (19, 35, 45, 48, 103, 122, 185, 188):
            print(at, i.bytes.hex(), i.mnemonic, i.op_str)
    assert body[185:194].hex() == '4c39fa0f87e6000000'
    assert body[429:442].hex() == 'b90800000041b81800000031f6'
    assert body[562:572].hex() == '48c1e003488d344031d2'
    assert struct.unpack_from('<Q', body, 37)[0] == (2**63-1)//24
    assert body[19:23].hex() == '4c8b7e40' and body[122:126].hex() == '498b5640'
    for offset in [7, 13, 19, 25, 31, 37, 48]:
        bad = bytearray(table)
        bad[offset] ^= 1
        assert routes(bad) != expected
        print('reject LSDA bit', offset)
    panic = targets[499]
    stub = t.body(panic)
    msg = panic + 11 + struct.unpack_from('<i', stub, 7)[0]
    slot = panic + 20 + struct.unpack_from('<i', stub, 16)[0]
    assert stub[11:14] == b'\x6a\x24\x5e' and stub[14:16] == b'\xff\x15'
    assert t.read(msg, 36) == b'panic in a destructor during cleanup'
    assert t.relative[slot] == 0x1680e40
    print('panic', stub.hex(), hex(msg), t.read(msg, 36), hex(slot), hex(t.relative[slot]))


def main():
    t = rows.insert.Target()
    print('RE-007 #3916', rows.insert.SHA, capstone.__version__)
    rows.MINIMUM = 140
    objects = rows.functions(Path(sys.argv[1]))
    def find(fragment):
        item, = [v for k, v in objects.items() if fragment in k and '16l1map_rows_probe' in k]
        return item
    collector, = [v for k, v in objects.items() if '6Tagged' in k and 'IntoIteryBW_EE9from_iter' in k]
    for args in [(0x2383800, 0x231e050, 0x231dc90, 0x2447830),
                 (0x5b716c0, 0x5963a10, 0x5963650, 0x51da3a0)]:
        a, b, c, i = args
        check(t, a, collector, b, i)
        for va, symbol in [(b, 'do_reserve_and_handle'), (c, 'finish_grow')]:
            obj = find(symbol)
            code, fields, table = rows.describe(obj)
            assert code == obj[0]
            body, refs = rows.compare(t, va, code, fields, table)
            print(symbol, hex(va), hex(va+len(body)), code.hex(), fields, refs)
            if va == b:
                assert [r['destination'] for r in refs] == ['0x141e264', hex(c), '0x141e264']
            print('target', body.hex(), 'raw equal', sum(x == y for x,y in zip(code, body)))
            for field in fields:
                off = field['offset']
                assert body[off:off+4] != bytes(4)


if __name__ == '__main__':
    main()
