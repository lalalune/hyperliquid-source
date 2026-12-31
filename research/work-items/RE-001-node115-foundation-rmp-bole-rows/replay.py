"""RE-001. Check the MessagePack User to BoleUserState reader and nested token map."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

ALLOC, FREE, ERR = 0x6355830, 0x635de30, 0x141e264
DUP, CUSTOM, RESUME = 0x79dce8, 0x30466c0, 0x63f0a50
PANIC = 0x1680cab
BOLE, TOKEN = 0x3743e90, 0x3738070
EXPECTED = [ALLOC, ERR, 0x45a0ec, 0x2f660a0, 0x306f9f0, 0x43bc0c0, 0x3cb7680,
            0x3da33b0, FREE, DUP, CUSTOM, FREE, RESUME, 0x36e0530, PANIC,
            0x36cd660, RESUME, PANIC]
TEXT = {0x45a0ec: 'User', DUP: 'duplicate key'}


def check_constant(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest].encode()
        assert obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))
        return TEXT[dest]
    raise AssertionError(hex(dest))


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED, strict=True):
        assert r['type'] in (2, 4, 9) and r['addend'] == -4
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 else dest
        assert value == expected, (hex(a), hex(pos), hex(dest), value)
        if r['type'] != 2 and value != RESUME:
            assert value in t.fde
        bindings.append([hex(dest), hex(value)])
    return bindings


def compare(t, target, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions = {}, {}, {}
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            if '4Rows' in symbol and 'visit_map' in symbol:
                if 'BoleUserState' in symbol:
                    a = BOLE
                elif 'BoleToken' in symbol:
                    assert 'LegMap' in symbol and 'UserTokenLegState' in symbol
                    a = TOKEN
                else:
                    continue
                assert a not in rows
                rows[a] = obj, fn
    pool, windows = bytearray(), []
    _, nested = rows[TOKEN]
    code, body = target.body(TOKEN), nested[1]
    assert len(code) == len(body) == 671
    fields = census.rows_for(nested)
    for field in fields:
        field.pop('symbol')
    metrics = census.byte_progress.compare(body, code, fields)
    assert metrics['relocation_qualified']
    print('nested', hex(TOKEN), len(body), metrics['raw_equal_bytes'],
          metrics['non_relocation_difference_offsets'][:16], flush=True)
    diagnostics = {hex(TOKEN): dict(symbol=census.demangle([nested[0]])[0],
                                    compiled=digest(body), captured=digest(code),
                                    fields=fields, **metrics)}
    a, caller, site, model = BOLE, 0x30b5d10, 0x30b5e45, 'BoleUserState'
    obj, fn = rows[a]
    body, code = fn[1], target.body(a)
    assert len(body) == len(code)
    rel = census.rows_for(fn)
    bindings = resolve(t, a, code, rel)
    result = census.byte_progress.compare(body, code, rel)
    assert result['relocation_qualified']
    _, bad, data = census.operand_check(t, obj, fn, a)
    assert not bad and b'duplicate key' in data
    constants, helpers, names = {}, {}, []
    for (_, kind, sym, _), want, r in zip(fn[2], EXPECTED, rel, strict=True):
        r.pop('symbol')
        if kind == 2:
            constants[hex(want)] = check_constant(t, defs, obj, sym, want)
            names.append('data')
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if name in functions:
            helper = functions[name][0]
            candidate = helper[1]
            actual = target.body(want)
            info = dict(compiled=len(candidate), target=len(actual))
            if len(candidate) == len(actual):
                metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
            helpers[hex(want)] = info
    names = census.demangle(names)
    assert any('from_unique_rows' in n and model in n for n in names)
    assert any('grow_one' in n and model in n for n in names)
    symbol, = census.demangle([fn[0]])
    f, = [f for f in frames if f['start'] == a]
    assert f['end'] == a + len(body)
    windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                        dependency=None, symbol='MessagePack L1Map rows ' + symbol,
                        relocations=rel, bindings=bindings, names=names, constants=constants,
                        caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                        body_sha256=digest(body), target_body_sha256=digest(code),
                        exception_table=unwind(t, f, obj, fn),
                        **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
    pool.extend(body)
    print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
          len(rel), constants, flush=True)
    print('direct helper checks', helpers, flush=True)
    assert code[0x2eb:0x2ed] == body[0x2eb:0x2ed] == bytes.fromhex('ff15')
    assert bindings[5] == ['0x64e6858', '0x43bc0c0']
    assert rel[5]['offset'] == 0x2ed and rel[5]['type'] == 9
    for offset in (0, 0x2ec):
        changed = bytearray(code)
        changed[offset] ^= 1
        assert not census.byte_progress.compare(body, changed, rel)['relocation_qualified']
    for r in rel:
        changed = bytearray(code)
        changed[r['offset']] ^= 1
        assert census.byte_progress.compare(body, changed, rel)['relocation_qualified']
        try:
            resolve(t, a, changed, rel)
        except AssertionError:
            continue
        raise AssertionError('accepted altered operand')
    assert not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']
    assert len(windows) == 1
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows, unregistered=diagnostics)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, off, child in [
        (0x30b5d10, 0x135, BOLE), (BOLE, 0x13c, 0x2f660a0),
        (BOLE, 0x174, 0x306f9f0), (0x306f9f0, 0x294, 0x33c42b0),
        (0x306f9f0, 0xa19, 0x33c42b0), (0x33c42b0, 0x135, TOKEN),
        (TOKEN, 0xd5, 0x2f5bfb0), (TOKEN, 0x103, 0x2f69630),
        (BOLE, 0x40c, 0x3da33b0), (0x3da33b0, 0x106, 0x39077c0),
    ]:
        assert (parent + off, 5, 'call', hex(child)) in ins(parent)
        print(hex(parent+off), 'calls', hex(child), flush=True)
    for off, text in [(0xce, 'BoleToken'), (0xfc, 'LegMap')]:
        site = TOKEN + off
        assert any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(TOKEN))
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        assert t.read(addr, len(text)) == text.encode()
        print(hex(site), hex(addr), text, flush=True)
    for a, stride, grow, skip in [(BOLE, 80, 0x43bc0c0, 0x58), (TOKEN, 40, 0x43bbc60, 0x144)]:
        assert (a + 0x19, 6, 'cmp', 'ebx, ' + hex((1 << 20) // stride)) in ins(a)
        assert any(p == a+0x30 and m == 'je' and op == hex(a+skip) for p, _, m, op in ins(a))
        assert (grow + 0x2c, 6, 'mov', 'r9d, ' + hex(stride)) in ins(grow)
        print(hex(a), stride, (1 << 20) // stride, flush=True)
    assert target.plt_import(RESUME) == '_Unwind_Resume'


def unlinked(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    fn, = (f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
           for f in census.Obj(p).funcs
           if all(x in f[0] for x in ('4Rows', 'visit_map', 'BoleUserState')))
    body = fn[1]
    code = target.body(BOLE)
    site = 0x2eb
    assert len(body) == len(code) - 1
    assert body[site] == 0xe8 and code[site:site+2] == bytes.fromhex('ff15')
    grow, = [r for r in census.rows_for(fn) if r['offset'] == site + 1]
    assert grow['type'] == 4
    print('unlinked', len(body), digest(body), hex(site), body[site:site+5].hex(),
          'target', len(code), code[site:site+6].hex(), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--control', required=True, type=Path)
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t, target)
    unlinked(target, args.control)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] == BOLE:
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
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls', flush=True)
