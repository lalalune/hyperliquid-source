"""RE-001. Follow validator and vote maps through the nested fields on node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

VALIDATOR = 0x3739460
OUTER, INNER = 0x373bfb0, 0x375cb50
CALLERS = {VALIDATOR: (0x3c7a330, 0x3c7a562),
           OUTER: (0x3c7fe70, 0x3c800a2), INNER: (0x3c6fc90, 0x3c6fec2)}
FREE, RESUME, PANIC, DUP = 0x635de30, 0x63f0a50, 0x1680cab, 0x79dce8
# Symbol selectors and expected destinations in object relocation order.
SITES = {
    VALIDATOR: ('ValidatorState', 'MapVisitor', [
        0x3f479f0, 0x421a240, 0x3f494c0, 0x43bbb80, 0x3da48c0, FREE,
        0x3cb3560, DUP, 0x46f3240, FREE, RESUME, 0x36cf1e0, PANIC, 0x36d0d80, RESUME, PANIC]),
    OUTER: ('KeyState', 'MapVisitor', [
        0x3f479f0, 0x421a240, 0x3f4a300, 0x43bbb80, 0x3da32e0, FREE,
        0x3cbe8d0, DUP, 0x46f3240, FREE, RESUME, 0x36d6460, PANIC, 0x36d7fa0, RESUME, PANIC]),
    INNER: ('Votes', 'MapVisitor', [
        0x3f47e00, 0x3f49280, 0x43bbb80, 0x3d88860, FREE, 0x3cbeab0,
        DUP, 0x46f3240, 0x36d23c0, PANIC, 0x3d88860, FREE, RESUME, PANIC, 0x36d5140, RESUME, PANIC]),
    0x3f494c0: ('ValidatorState', 'next_value_seed', [0x3ef1a90, 0x40a4af0, 0x647dd08, 0x1681da0]),
    0x36cf1e0: ('ValidatorState', 'drop_in_place', [FREE, 0x3904b80]),
    0x36d0d80: ('ValidatorState', 'drop_in_place', [0x3da48c0, FREE, FREE, RESUME]),
    0x3f4a300: ('KeyState', 'next_value_seed', [0x3ef1a90, 0x4101a40, 0x647dd08, 0x1681da0]),
    0x3f49280: ('Votes', 'next_value_seed', [0x3ef1a90, 0x40b2660, 0x647dd08, 0x1681da0]),
    0x36d6460: ('KeyState', 'drop_in_place', [0x3931db0, 0x458e100, FREE, FREE, RESUME]),
    0x36d7fa0: ('KeyState', 'drop_in_place', [0x3da32e0, FREE, FREE, RESUME]),
    0x3da32e0: ('KeyState', '4drop', [FREE, 0x3931db0, 0x458e100, FREE, 0x3d8a6b0, RESUME, PANIC]),
    0x36d5140: ('Votes', 'drop_in_place', [0x3d88860, FREE, 0x3d88860, FREE, RESUME, PANIC]),
}


def extract(t, directory):
    found = {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('niche_rows-*.niche_rows.*.rcgu.o')):
        obj = census.Obj(path)
        for fn in obj.funcs:
            symbol, body = fn[:2]
            if '10MapVisitor' in symbol and 'visit_map' in symbol:
                if 'NoVoter' in symbol:
                    found['empty'] = fn
            for a, (model, role, _) in SITES.items():
                if model not in symbol or role not in symbol or len(body) != t.fde[a] - a:
                    continue
                if role == 'MapVisitor' and 'visit_map' not in symbol:
                    continue
                if a == 0x36cf1e0:
                    name, = census.demangle([symbol])
                    if '::<(niche_rows::Address, niche_rows::ValidatorState)>' not in name:
                        continue
                    # Only use the pair cleanup emitted alongside its visitor.
                    if not any('ValidatorState' in f[0] and '10MapVisitor' in f[0]
                               and 'visit_map' in f[0] for f in obj.funcs):
                        continue
                # ThinLTO may import the same cleanup function in multiple units.
                if a in found:
                    assert found[a][1][1] == body and a not in CALLERS
                else:
                    found[a] = obj, fn
    return found


def resolve(t, code, address, rel, expected):
    result = []
    for r, want in zip(rel, expected, strict=True):
        assert r['type'] in (2, 4, 9) and r['addend'] == -4
        x = r['offset']
        dest = address + x + 4 + struct.unpack_from('<i', code, x)[0]
        value = t.rel.get(dest) if r['type'] == 9 else dest
        assert value == want, (hex(address), hex(x), hex(dest), value)
        if r['type'] != 2 and want != RESUME:
            assert value in t.fde
        result.append([hex(dest), hex(value)])
    return result


def compare(t, target, frames, directory):
    found = extract(t, directory)
    pool, windows, helpers = bytearray(), [], []
    for a, (model, role, expected) in SITES.items():
        obj, fn = found[a]
        code = target.body(a)
        body = fn[1]
        assert len(body) == len(code)
        _, bad, data = census.operand_check(t, obj, fn, a)
        assert not bad
        rel = census.rows_for(fn)
        names = census.demangle([r.pop('symbol') for r in rel])
        names = ['anon.' if n.startswith('anon.') else n for n in names]
        symbol, = census.demangle([fn[0]])
        bindings = resolve(t, code, a, rel, expected)
        result = census.byte_progress.compare(body, code, rel)
        assert result['relocation_qualified']
        row = dict(start=a, end=t.fde[a], symbol=symbol, relocations=rel,
                   names=names, bindings=bindings, body_sha256=digest(body),
                   target_body_sha256=digest(code), **result)
        print(hex(a), len(code), result['raw_equal_bytes'], result['equal_non_relocation_bytes'], flush=True)
        if a not in CALLERS:
            helpers.append(row)
            continue
        assert data == [b'duplicate key']
        assert model in names[expected.index(0x43bbb80)]
        caller, site = CALLERS[a]
        f, = [f for f in frames if f['start'] == a]
        row.update(component='foundation', dependency=None, offset=len(pool),
                   caller=hex(caller), site=hex(site), exception_table=unwind(t, f, obj, fn),
                   **{k: f[k] for k in ('cie', 'fde', 'lsda')})
        row['symbol'] = 'Nested map [layout representatives] ' + symbol
        windows.append(row)
        pool.extend(body)
        edited = bytearray(code)
        edited[rel[expected.index(0x43bbb80)]['offset']] ^= 1
        controls = [(a, edited)]
        if a in (VALIDATOR, OUTER):
            other = OUTER if a == VALIDATOR else VALIDATOR
            controls.append((other, target.body(other)))
        for address, control in controls:
            assert census.byte_progress.compare(body, control, rel)['relocation_qualified']
            try:
                resolve(t, control, address, rel, expected)
            except AssertionError:
                continue
            raise ValueError('undetected binding change')
    by_va = {hex(h['start']): h['symbol'] for h in helpers}
    for row in windows:
        for name, (_, dest) in zip(row['names'], row['bindings'], strict=True):
            if dest in by_va:
                assert name == by_va[dest], (name, by_va[dest])
    empty = found['empty']
    mismatch = census.byte_progress.compare(empty[1], target.body(0x3755170), census.rows_for(empty))
    assert mismatch['non_relocation_difference_offsets'] == [35, 36]
    assert windows[0]['symbol'] != windows[1]['symbol']
    assert windows[0]['body_sha256'] == windows[1]['body_sha256']
    assert windows[0]['names'][6] != windows[1]['names'][6]
    try:
        census.byte_progress.compare(pool[:663], target.body(VALIDATOR), windows[0]['relocations'])
    except ValueError as err:
        assert 'extent' in str(err)
    else:
        raise ValueError('accepted truncation')
    print('rejected swapped visitors, truncation and empty key 253/253 differing at 35 and 36', flush=True)
    # Main already owns the other instances through p06-l1map-readers.
    # Keep their comparisons for cross-checking without registering them again.
    controls = []
    original, pool = pool, bytearray()
    for row in windows:
        start = row.pop('offset')
        code = original[start:start + row['end'] - row['start']]
        if row['start'] in (INNER,):
            row['offset'] = len(pool)
            pool.extend(code)
        else:
            row['compiled_hex'] = code.hex()
            controls.append(row)
    windows = [row for row in windows if 'offset' in row]
    print('registration', len(windows), len(pool), 'prior controls', len(controls), flush=True)
    doc = dict(target_sha256=census.SHA, prior_controls=controls, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               windows=windows, unregistered_helpers=helpers, empty_key_control=mismatch)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (caller, site) in CALLERS.items():
        assert (site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)
    for a, offset, dest in [(0x40a4af0, 0x3b7, 0x3c8ac30),
                            (0x40a4af0, 0x598, 0x3c8ac30), (0x3c8ac30, 0x232, 0x373b9c0),
                            (0x4101a40, 0x291, 0x3c6fc90), (0x4101a40, 0x568, 0x3c6fc90),
                            (0x40b2660, 0x2b4, 0x3ca7450), (0x3ca7450, 0x232, 0x3755170)]:
        assert (a + offset, 5, 'call', hex(dest)) in md.disasm_lite(target.body(a), a)
    for a, offset, name in [(0x40a4af0, 0x6f9, b'delegator_to_epoch_delegation'),
                            (0x40a4af0, 0x810, b'total_delegated'),
                            (0x4101a40, 0x515, b'qst'), (0x4101a40, 0x8ca, b'vts'),
                            (0x40b2660, 0x5a4, b'vks'), (0x40b2660, 0x9d1, b'hvs')]:
        lea = a + offset
        assert t.read(lea, 3) == b'\x48\x8d\x05'
        addr = lea + 7 + struct.unpack('<i', t.read(lea + 3, 4))[0]
        assert t.read(addr, len(name)) == name
        print(hex(lea), hex(addr), name.decode(), flush=True)
    grow = [(m, op) for _, _, m, op in md.disasm_lite(target.body(0x43bbb80), 0x43bbb80)]
    assert ('mov', 'r9d, 0x40') in grow and ('mov', 'r8d, 8') in grow
    assert target.plt_import(RESUME) == '_Unwind_Resume'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CALLERS:
            assert cies[f['cie']]['personality_slot'] == 0x64efa28
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data), flush=True)
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, opcode and binding controls', flush=True)
