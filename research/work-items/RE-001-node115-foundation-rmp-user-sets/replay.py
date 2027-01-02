"""RE-001. Check three L1Map visitors sharing the User set iterator cleanup."""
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
PANIC, DROP, NEXT = 0x1680cab, 0x3935f50, 0x39094e0
MULTI, OUTCOME, HIP = 0x374c9f0, 0x375e760, 0x3760a20
CALLERS = {
    MULTI: (0x31fcd00, 0x31fce35, 'MultiSigSigners'),
    OUTCOME: (0x3347ed0, 0x3348005, 'OutcomeSubDeployerActionVariant'),
    HIP: (0x31205b0, 0x31206e5, 'Hip3SubDeployerActionVariant'),
}
CLEANUP = [NEXT, FREE, DUP, CUSTOM, ERR, DROP, PANIC]
SETS = [0x325ec80, 0x43bbe20]
END = [0x36d29c0, PANIC, DROP, FREE, RESUME, PANIC]
EXPECTED = {
    MULTI: [ALLOC, 0x45a0ec, 0x2f660a0, 0x33a5080, 0x43bbe90, 0x3cb99e0,
            *CLEANUP, 0x36ce640, PANIC, DROP, RESUME, FREE, RESUME, PANIC],
    OUTCOME: [ALLOC, 0x7bb494, 0x6476260, 0x2f3caa0, *SETS, 0x3cc08e0, *CLEANUP, *END],
    HIP: [ALLOC, 0x7d2a71, 0x648a7b8, 0x2f38840, *SETS, 0x3cb9cd0, *CLEANUP, *END],
}
TEXT = {0x45a0ec: 'User', DUP: 'duplicate key', 0x7bb494: CALLERS[OUTCOME][2],
        0x7d2a71: CALLERS[HIP][2]}
TABLE = {
    0x6476260: ('registerAndAssociateNamedOutcomeFromTemplate registerQuestionFromTemplate '
                'registerStandaloneOutcomeFromTemplate settleOutcome settleQuestion').split(),
    0x648a7b8: ('registerAsset setOracle insertMarginTable setFeeRecipient haltTrading '
                'setMarginTableIds setOpenInterestCaps setFundingMultipliers setMarginModes '
                'setDeployerFees setFeeScale setFundingInterestRates disableDex setPerpAnnotation '
                'migrateDexQuoteToken setFundingClamps hip3Star').split(),
}


def check_constant(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest].encode()
        if not (obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))):
            raise AssertionError()
        return TEXT[dest]
    variants = TABLE[dest]
    if not (size == len(variants) * 16 and off == 0):
        raise AssertionError()
    if not (set(obj.relocs[i]) == set(range(0, size, 16))):
        raise AssertionError()
    for j, variant in enumerate(variants):
        pos = j * 16
        kind, item, add = obj.relocs[i][pos]
        if not (kind == 1):
            raise AssertionError()
        idx, start, _ = obj.referent(item, add)
        length = struct.unpack_from('<Q', obj.bytes(i), pos + 8)[0]
        if not (t.read(dest + pos + 8, 8) == struct.pack('<Q', length)):
            raise AssertionError()
        if not (obj.bytes(idx)[start:start+length] == variant.encode() == t.read(t.rel[dest+pos], length)):
            raise AssertionError()
    return variants


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        if not (r['type'] in (2, 4, 9) and r['addend'] == -4):
            raise AssertionError()
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 else dest
        if not (value == expected):
            raise AssertionError((hex(a), hex(pos), hex(dest), value))
        if r['type'] != 2 and value != RESUME:
            if not (value in t.fde):
                raise AssertionError()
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
                if 'ValidatorState' in symbol or 'EpochDelegation' in symbol:
                    if 'ValidatorState' in symbol:
                        print('excluded ValidatorState', len(fn[1]), 'target', len(target.body(0x3766880)))
                    continue
                a, = [a for a, (_, _, model) in CALLERS.items() if model in symbol]
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    pool, windows = bytearray(), []
    for a, (caller, site, model) in CALLERS.items():
        obj, fn = rows[a]
        body, code = fn[1], target.body(a)
        if not (len(body) == len(code)):
            raise AssertionError()
        rel = census.rows_for(fn)
        bindings = resolve(t, a, code, rel)
        result = census.byte_progress.compare(body, code, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        _, bad, data = census.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in data):
            raise AssertionError()
        constants, helpers, names = {}, {}, []
        for (_, kind, sym, _), want, r in zip(fn[2], EXPECTED[a], rel, strict=True):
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
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='MessagePack L1Map rows ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        print('direct helper checks', helpers)
        if a != MULTI:
            table = next(x for x in constants if int(x, 16) in TABLE)
            base = int(table, 16)
            index = EXPECTED[a].index(base)
            entry = fn[2][index][2]
            original = t.rel[base]
            try:
                t.rel[base] = t.rel[base+16]
                check_constant(t, defs, obj, entry, base)
            except AssertionError:
                pass
            else:
                raise AssertionError('accepted swapped variant pointer')
            finally:
                t.rel[base] = original
        if a in (OUTCOME, HIP):
            other = HIP if a == OUTCOME else OUTCOME
            swapped = census.byte_progress.compare(body, target.body(other), rel)
            if not (swapped['non_relocation_difference_offsets'] == [187, 193, 359]):
                raise AssertionError()
            print('crossed enum fails at +0xbb, +0xc1, +0x167')
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            if not (census.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, changed, rel)
            except AssertionError:
                continue
            raise AssertionError('accepted altered operand')
        if not (not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']):
            raise AssertionError()
    if not (len({w['body_sha256'] for w in windows}) == 3):
        raise AssertionError()
    controls = windows[:2]
    if not ([w['start'] for w in controls] == [MULTI, OUTCOME]):
        raise AssertionError()
    windows = windows[2:]
    if not (windows[0]['start'] == HIP):
        raise AssertionError()
    pool = pool[windows[0]['offset']:]
    windows[0]['offset'] = 0
    for w in controls:
        del w['offset']
    doc = dict(unregistered=controls, target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for a, (caller, site, model) in CALLERS.items():
        if not ((site, 5, 'call', hex(a)) in ins(caller)):
            raise AssertionError()
        stride, grow = (56, 0x43bbe90) if a == MULTI else (32, 0x43bbe20)
        if not (any(m == 'cmp' and op.endswith(', ' + hex((1 << 20) // stride))
                   for _, _, m, op in ins(a))):
            raise AssertionError()
        if not ((grow + 0x2c, 6, 'mov', 'r9d, ' + hex(stride)) in ins(grow)):
            raise AssertionError()
        if a != MULTI:
            if not ((a+0x2b, 6, 'je', hex(a+0x1b1)) in ins(a)):
                raise AssertionError()
            if not ((a+0x164, 4, 'cmp', 'r12b, ' + ('5' if a == OUTCOME else '0x17')) in ins(a)):
                raise AssertionError()
        else:
            if not ((a+0x31, 6, 'je', hex(a+0x293)) in ins(a)):
                raise AssertionError()
        print(hex(site), 'calls', hex(a), 'stride', stride, 'capacity cap', (1 << 20) // stride)

    for parent, offset, child in [
        (0x33a5080, 0x2de, 0x325ec80), (0x33a5080, 0x8d7, 0x325ec80),
        (0x2f38840, 0x181, 0x444ad70), (0x444ad70, 0x17, 0x3098250),
        (0x3098250, 0x4d6, 0x444f660), (0x444ad70, 0x3ae, 0x2f3df30),
    ]:
        if not ((parent+offset, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError()
        print(hex(parent+offset), 'calls', hex(child))
    for off, data in [(0xb0c, b'authorizedUsers'), (0xef6, b'threshold')]:
        site = 0x33a5080 + off
        if not (any(x == site and m == 'lea' and 'rip' in op for x, _, m, op in ins(0x33a5080))):
            raise AssertionError()
        va = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        if not (t.read(va, len(data)) == data):
            raise AssertionError()
        print(hex(site), hex(va), data)
    for off, name in [(0x96, b'setFeeRecipient'), (0xba, b'setDeployerFees'),
                      (0x17e, b'haltTrading'), (0x1a2, b'setFeeScale')]:
        base = 0x444f660
        table = 0x7cd118
        entry = table + 4 * (len(name)-8)
        if not (table + struct.unpack('<i', t.read(entry, 4))[0] == base + off - (36 if name in (b'setDeployerFees', b'setFeeScale') else 0)):
            raise AssertionError()
        code = ins(base)
        for delta, reg, part in [(0, 'rax', name[:8]), (13, 'rcx', name[-8:])]:
            if not ((base+off+delta, 10, 'movabs',
                    reg + ', ' + hex(int.from_bytes(part, 'little'))) in code):
                raise AssertionError()
        if not ((base+off+10, 3, 'xor', 'rax, qword ptr [rsi]') in code):
            raise AssertionError()
        if not ((base+off+23, 4, 'xor', f'rcx, qword ptr [rsi + {len(name)-8}]') in code):
            raise AssertionError()
        if not ((base+off+27, 3, 'or', 'rcx, rax') in code):
            raise AssertionError()
        if off in (0x96, 0x17e):
            alternate = '0x444f980' if off == 0x96 else '0x444f989'
            if not ((base+off+30, 6, 'je', alternate) in code):
                raise AssertionError()
            continue
        if not ((base+off+30, 6, 'jne', '0x444f965') in code):
            raise AssertionError()
        if not ((base+off+36, 5, 'mov', 'word ptr [rdi], 0x909') in code):
            raise AssertionError()
        print(hex(base+off), name, '=> 0x0909')
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()

def extra_variant(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    readers = [fn for obj in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o'))
               for fn in census.Obj(obj).funcs if '4Rows' in fn[0] and 'visit_map' in fn[0]
               and CALLERS[HIP][2] in fn[0]]
    fn, = readers
    body = fn[1]
    code = target.body(HIP)
    if not (len(body) == len(code) == 1119):
        raise AssertionError()
    result = census.byte_progress.compare(body, code, census.rows_for(fn))
    if not (result['non_relocation_difference_offsets'] == [0x167]):
        raise AssertionError()
    if not (body[0x167] == 24 and code[0x167] == 23):
        raise AssertionError()
    print('separate SetFeeScale', len(body), digest(body), 'rejected +0x167, 24 vs 23')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--control', type=Path, required=True)
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    extra_variant(target, args.control)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CALLERS:
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode, table and binding controls')
