"""RE-001. Disambiguate three 615-byte visitors by their cleanup paths on node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

CALLERS = {
    0x373c8f0: (0x3cb1510, 0x3cb1742),
    0x3742b30: (0x3caeab0, 0x3caece2),
    0x374ace0: (0x3c9c060, 0x3c9c292),
}
FREE, RESUME, PANIC, DUP = 0x635de30, 0x63f0a50, 0x1680cab, 0x79dce8
# Visitor, layout, seed, field reader, Vec::drop, builder, pair and Vec glue, pair destinations.
ROWS = [
    (0x373c8f0, 'Signed', 0x3f49340, 0x4035850, 0x3d88200, 0x3cb3f00, 0x36d3780, 0x36d6070,
     [FREE, 0x3909890, FREE, 0x39114d0, 0x36cf740, RESUME, PANIC]),
    (0x3742b30, 'Members', 0x3f48a40, 0x40c3180, 0x3d88f50, 0x3cb80c0, 0x36d2cb0, 0x36d57f0,
     [FREE, 0x39094e0, FREE, 0x39094e0, 0x36ce010, RESUME, PANIC]),
    (0x374ace0, 'Hashes', 0x3f49f40, 0x411e5d0, 0x3d86810, 0x3cb7870, 0x36d18e0, 0x36d4e10,
     [FREE, 0x3911120, 0x3909ff0, 0x36e1920, RESUME, PANIC]),
]
SITES = {}
for visitor, label, seed, fields, drop, build, pair, vector, bindings in ROWS:
    SITES[visitor] = (label, 'MapVisitor', [
        0x3f47e00, seed, 0x43bbb80, drop, FREE, build, DUP, 0x46f3240, pair,
        PANIC, drop, FREE, RESUME, PANIC, vector, RESUME, PANIC])
    SITES[seed] = (label, 'next_value_seed', [0x3ef1a90, fields, 0x647dd08, 0x1681da0])
    SITES[pair] = (label, 'drop_in_place', bindings)
    SITES[vector] = (label, 'drop_in_place', [drop, FREE, drop, FREE, RESUME, PANIC])


def extract(t, directory):
    found = {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('niche_rows-*.niche_rows.*.rcgu.o')):
        obj = census.Obj(path)
        for fn in obj.funcs:
            symbol, body = fn[:2]
            for a, (model, role, _) in SITES.items():
                if model not in symbol or role not in symbol or len(body) != t.fde[a] - a:
                    continue
                if role == 'MapVisitor' and 'visit_map' not in symbol:
                    continue
                if role == 'drop_in_place':
                    name, = census.demangle([symbol])
                    if f'((), niche_rows::{model})' not in name:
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
        print(hex(a), len(code), result['raw_equal_bytes'], result['equal_non_relocation_bytes'])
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
        controls.extend((b, target.body(b)) for b in (*CALLERS, 0x375cb50) if b != a)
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
    assert len(set(w['symbol'] for w in windows)) == 3
    assert len(set(w['body_sha256'] for w in windows)) == 1
    assert len(set(w['names'][5] for w in windows)) == 3
    for a, b in ((0x36d3780, 0x36d2cb0), (0x36d2cb0, 0x36d3780)):
        fn = found[a][1]
        mismatch = census.byte_progress.compare(fn[1], target.body(b), census.rows_for(fn))
        assert not mismatch['relocation_qualified']
        print('rejected swapped cleanup', hex(a), hex(b), mismatch['non_relocation_difference_offsets'][:8])
    print('rejected nine visitor swaps and three changed growth operands')
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               windows=windows, unregistered_helpers=helpers)
    return bytes(pool), json.dumps(doc, indent=2, sort_keys=True).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (caller, site) in CALLERS.items():
        assert (site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)
    for a, offset, dest in [
        (0x4035850, 0x2b4, 0x3c98000), (0x3c98000, 0x204, 0x3752080),
        (0x4035850, 0x317, 0x3c9b2c0), (0x3c9b2c0, 0x232, 0x3722e70),
        (0x40c3180, 0x2b4, 0x3c91620), (0x40c3180, 0x317, 0x3c91620),
        (0x3c91620, 0x232, 0x3734ee0), (0x411e5d0, 0x2a0, 0x3cb0dd0),
        (0x3cb0dd0, 0x251, 0x430a870), (0x411e5d0, 0x308, 0x3ca1ae0),
        (0x3ca1ae0, 0x232, 0x374d230),
    ]:
        assert (a + offset, 5, 'call', hex(dest)) in md.disasm_lite(target.body(a), a)
    for a, offset, name in [
        (0x4035850, 0x5a4, b'vks'), (0x4035850, 0x9d1, b'hvs'),
        (0x40c3180, 0x5a4, b'vks'), (0x40c3180, 0x9e1, b'hvs'),
        (0x411e5d0, 0x5a5, b'vks'), (0x411e5d0, 0x854, b'hvs'),
    ]:
        lea = a + offset
        assert t.read(lea, 3) == b'\x48\x8d\x05'
        addr = lea + 7 + struct.unpack('<i', t.read(lea + 3, 4))[0]
        assert t.read(addr, len(name)) == name
        print(hex(lea), hex(addr), name.decode())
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
    print('node115', digest(t.raw))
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
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, opcode and binding controls')
