"""Compare the disabled_node_ips element and follow its object relocations."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-008-staking-disabled-ip'))
import verify as payload
from census import check_memcpy, load, masks, sha, state, unwind, visitors

START = 0x26a7330
CALLS = {'WireAddr': payload.IP, 'do_reserve_and_handle17': payload.RESERVE,
         'format_escaped_str_contents17': payload.ESCAPE, 'format_u817': payload.OCTET}
PANIC = 0x1681da0


def literal(t, obj, sym, defs, addr):
    obj, i, p, data = payload.referent(obj, sym, defs)
    if addr == 0x5f3ede:
        assert data == t.read(addr, 2) == b'Ip'
        return dict(literal='Ip')
    if addr == 0x5f1383:
        assert data == t.read(addr, 200) == payload.PAIRS
        return dict(digit_pairs_sha256=sha(data))
    assert addr == 0x64377c0 and t.rel[addr] == 0x449ad3
    kind, file, add = obj.relocs[i][p]
    assert kind == 1
    j, q, _ = obj.referent(file, add)
    _, n, line, column = struct.unpack('<QQII', data)
    assert obj.bytes(j)[q:q+n].endswith(b'/serde_json-1.0.154/src/ser.rs')
    assert (line, column) == (2022, 9)
    assert t.read(addr+8, 16) == struct.pack('<QII', 59, line, column)
    assert t.read(t.rel[addr], 59).endswith(b'/serde_json/src/ser.rs')
    return dict(line=line, column=column, source_suffix_only=True)


def compare(t, folder):
    funcs, defs = load(folder)
    name, = [n for n, (_, f) in funcs.items() if '..NodeIp$GT$9serialize17' in n and len(f[1]) == 806]
    prior = json.loads((payload.HERE/'comparison.json').read_bytes())
    assert prior['target'] == state.SHA
    previous = {int(r['start'], 16): r for r in prior['records']}
    names = {START: name}
    results = {}
    for a in (START, payload.IP, payload.RESERVE, payload.ESCAPE, PANIC, payload.OCTET):
        obj, (symbol, body, fields, section, offset) = funcs[names[a]]
        size = t.fde[a] - a
        assert offset == 0 and len(body) == size
        target = t.read(a, size)
        rows = masks(fields, body)
        assert visitors.matches(body, target, rows)
        assert not visitors.matches(body[:-1], target, rows)
        result = dict(start=a, end=a+size, symbol=symbol, source_offset=0,
                      source_body_sha256=sha(body), target_body_sha256=sha(target),
                      raw_equal=sum(x == y for x, y in zip(body, target)),
                      relocations=rows, unwind=unwind(t, a, obj, section))
        results[hex(a)] = result
        if a in previous:
            assert sha(body) == previous[a]['raw_sha256']
            assert result['unwind'] == previous[a]['unwind']
        if a not in (START, payload.IP):
            # Only the first two functions are placed here.
            continue
        placed = bytearray(body)
        for row, (x, k, sym, add) in zip(rows, fields):
            label = sym.name
            if k == 4:
                dst, = [v for key, v in CALLS.items() if key in label]
                assert names.setdefault(dst, label) == label
            elif k == 2:
                dst = {252:0x5f3ede, 796:0x64377c0, 83:0x5f1383, 112:0x5f1383}[x]
                row.update(literal(t, obj, sym, defs, dst))
            elif label == 'memcpy':
                dst = 0x64df508
                row.update(check_memcpy(t, dst))
            else:
                dst = 0x64df520
                assert 'panic_const_add_overflow' in label and t.rel[dst] == PANIC
                names[PANIC] = label
                row.update(pointee=hex(PANIC))
            assert visitors.rel(t, a+x) == dst
            struct.pack_into('<i', placed, x, dst+add-(a+x))
            row.update(destination=hex(dst), symbol=label)
        assert placed == target
        masked = {i for x, *_ in fields for i in range(x, x+4)}
        assert len(masked) == 4 * len(fields)
        for i in range(size):
            bad = bytearray(placed)
            bad[i] ^= 1
            assert bad != target
            assert visitors.matches(body, bad, rows) == (i in masked)
        if a == START:
            assert t.read(a+size, 1) == b'\xcc'
            assert len(rows) == 16
            for twin, child in [(0x422fb10, 0x466f7a0), (0x5a2fb10, 0x50a2560)]:
                assert visitors.matches(body, t.read(twin, size), rows)
                assert visitors.rel(t, twin+340) == child and placed != t.read(twin, size)
            raw = body
    return dict(target=state.SHA, records=[results.pop(hex(START))], helpers=results), raw


if __name__ == '__main__':
    assert __debug__ and len(sys.argv) in (3, 4)
    t = state.Target()
    print('Linux x86-64 node #115', state.SHA)
    payload.path(t)
    left, right = map(Path, sys.argv[1:3])
    assert left.resolve() != right.resolve()
    result, raw = compare(t, left)
    assert (result, raw) == compare(t, right)
    for name, data in [('census.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', raw)]:
        if len(sys.argv) == 4:
            assert sys.argv[3] == '--emit'
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, sha(data))
    for r in result['records'] + list(result['helpers'].values()):
        length = r['end'] - r['start']
        fields = len(r['relocations'])
        print(hex(r['start']), length, 'raw', r['raw_equal'], 'fields', fields,
              'equal outside fields', length-4*fields, 'CFI', len(bytes.fromhex(r['unwind']['cfi'])))
    print('Two builds agree. Placed 806 + 382 bytes. Rejected both wrong placements,')
    print('all six truncations and all 1188 single-byte changes after placement.')
