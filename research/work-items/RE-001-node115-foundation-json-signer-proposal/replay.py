"""RE-001. Compare the JSON signer and proposal L1Map visitors."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

RESUME, MEMCPY = 0x63f0a50, 0x64df508
SIGN_MAP, SIGN_SEQ, PROPOSALS = 0x373a460, 0x376fd60, 0x376a720
CASES = {
    SIGN_MAP: ('User', 'MultiSigSigners', 'serde_json', 'visit_map', 0x3c955e0, 0x3c95812),
    PROPOSALS: ('L1TxHash', 'Proposal', 'serde_json', 'visit_seq', 0x3ca8230, 0x3ca8321),
    SIGN_SEQ: ('User', 'MultiSigSigners', 'serde_json', 'visit_seq', 0x3c955e0, 0x3c956d1),
}
TEXT = {0x79dce8: 'duplicate key'}
SET_CLEANUP = [
    0x39094e0, 0x635de30, 0x3cb99e0, 0x79dce8, 0x46f3240, 0x3935f50,
    0x1680cab, 0x36ce640, 0x1680cab, 0x3935f50, RESUME, 0x635de30, RESUME, 0x1680cab,
]
EXPECTED = {
    SIGN_MAP: [0x3f479f0, 0x421a240, 0x3f4c5c0, 0x43bbe90, *SET_CLEANUP],
    SIGN_SEQ: [0x43bbe90, 0x3f712c0, *SET_CLEANUP],
    PROPOSALS: [
        MEMCPY, 0x3f66eb0, 0x43bc8a0, 0x3d95770, 0x635de30, 0x3cba660,
        0x79dce8, 0x46f3240, 0x36dc730, 0x1680cab, 0x3d95770, 0x635de30,
        RESUME, 0x1680cab, 0x36cee50, RESUME, 0x1680cab,
    ],
}


def select(symbol):
    if '4Rows' in symbol and ('visit_map' in symbol or 'visit_seq' in symbol):
        name, = census.demangle([symbol])
        for a, (key, model, wire, method, *_) in CASES.items():
            if name.startswith('<row_reads::Rows<') and all(
                token in name for token in (key, model, wire + '::', method)
            ) and 'SeqDeserializer' not in name:
                return a
    return None


def check_constant(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest].encode()
        if not (obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))):
            raise AssertionError()
        return TEXT[dest]
    raise AssertionError(hex(dest))


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        if not (r['type'] in (2, 4, 9) and r['addend'] == -4):
            raise AssertionError()
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 and dest != MEMCPY else dest
        if not (value == expected):
            raise AssertionError((hex(a), hex(pos), hex(dest), value))
        if r['type'] != 2 and value not in (RESUME, MEMCPY):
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
            a = select(symbol)
            if a:
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    pool, windows = bytearray(), []
    for a, (key, model, wire, method, caller, site, *_) in CASES.items():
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
            if want == MEMCPY:
                if not (name == target.imports[want] == 'memcpy'):
                    raise AssertionError()
            if name in functions:
                helper = functions[name][0]
                candidate = helper[1]
                actual = target.body(want)
                info = dict(compiled=len(candidate), target=len(actual),
                            compiled_sha256=digest(candidate), target_sha256=digest(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        if a == PROPOSALS:
            first, wrong_index = 3, 8
            if not (names[3] == names[10] and key in names[3]):
                raise AssertionError()
            if not (key not in names[8] and 'Vec<' in names[14]):
                raise AssertionError()
            if not (all('drop_in_place' in names[i] and model in names[i] for i in (3, 8, 14))):
                raise AssertionError()
        else:
            first = len(names) - len(SET_CLEANUP)
            wrong_index = first + 5
            tail = names[first:]
            if not ('dying_next' in tail[0] and 'SetValZST' in tail[0]):
                raise AssertionError()
            if not (tail[5] == tail[9] and 'BTreeMap' in tail[5] and 'SetValZST' in tail[5]):
                raise AssertionError()
            if not ('Vec<' in tail[7] and model in tail[7]):
                raise AssertionError()
        checks = ((0x3d95770, 0x36dc730, 0x36cee50) if a == PROPOSALS else
                  (0x39094e0, 0x3935f50, 0x36ce640))
        if not (all(helpers[hex(x)]['qualified'] for x in checks)):
            raise AssertionError()
        if a == SIGN_MAP:
            if not (helpers['0x421a240']['qualified'] and helpers['0x3f4c5c0']['qualified']):
                raise AssertionError()
        print('cleanup', hex(EXPECTED[a][first]), hex(EXPECTED[a][wrong_index]))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map signer/proposal rows (model) ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'))
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        pos = rel[first]['offset']
        for idx in (wrong_index, 14 if a == PROPOSALS else first + 7):
            wrong = bytearray(code)
            struct.pack_into('<i', wrong, pos, EXPECTED[a][idx] - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected alternate drop', hex(EXPECTED[a][idx]), 'at', hex(a+pos))
            else:
                raise AssertionError('accepted incorrect cleanup')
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
    if not (windows[0]['names'][4:] == windows[2]['names'][2:]):
        raise AssertionError()
    if not (len({w['body_sha256'] for w in windows}) == 3):
        raise AssertionError()
    if not (len({w['target_body_sha256'] for w in windows}) == 3):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x3fe72a0, 0x3fe7536, 0x3c955e0),
        (0x3fe72a0, 0x3fe7609, 0x3c955e0),
        (0x3ef45b0, 0x3ef5b59, 0x3ca8230),
        *((case[4], case[5], a) for a, case in CASES.items()),
        (0x3f4c5c0, 0x3f4c651, 0x4084aa0),
        (0x3f712c0, 0x3f71576, 0x4084aa0),
        (0x3f66eb0, 0x3f670b0, 0x4009ad0),
        (0x374c9f0, 0x374ccd2, 0x3cb99e0),
        (0x374c9f0, 0x374ce76, 0x39094e0),
        (0x374c9f0, 0x374cf04, 0x3935f50),
        (0x3764c00, 0x3764f38, 0x3cba660),
        (0x3764c00, 0x3765010, 0x3d95770),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for base, site, text in [
        (0x3fe72a0, 0x3fe7744, b'user_to_multi_sig_signers'),
        (0x4084aa0, 0x40850ee, b'authorizedUsers'),
        (0x4084aa0, 0x4085519, b'threshold'),
        (0x4084aa0, 0x4085149, b'struct MultiSigSigners with 2 elements'),
        (0x4009ad0, 0x400a805, b'struct Proposal with 7 elements'),
        (0x4009ad0, 0x400a51f, b'title'),
        (0x4009ad0, 0x400a87b, b'votes'),
        (0x3764c00, 0x3764cdb, b'L1TxHash'),
    ]:
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(base))):
            raise AssertionError()
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        value = t.rel.get(addr, addr)
        if not (t.read(value, len(text)) == text):
            raise AssertionError(hex(site))
        print(hex(site), hex(value), text.decode())
    for a, site, op, arg in [
        (SIGN_MAP, 0x373a4c5, 'imul', 'rcx, rbx, 0x38'),
        (SIGN_MAP, 0x373a519, 'je', '0x373a611'),
        (SIGN_MAP, 0x373a57b, 'je', '0x373a611'),
        (SIGN_MAP, 0x373a750, 'je', '0x373a77f'),
        (SIGN_SEQ, 0x376fdd5, 'imul', 'rcx, r12, 0x38'),
        (SIGN_SEQ, 0x376ffd5, 'je', '0x3770004'),
        (PROPOSALS, 0x376a7a4, 'mov', 'edx, 0xa0'),
        (PROPOSALS, 0x376a9a2, 'je', '0x376a9d5'),
        (0x43bbe90, 0x43bbebc, 'mov', 'r9d, 0x38'),
        (0x43bc8a0, 0x43bc8cc, 'mov', 'r9d, 0xa0'),
    ]:
        if not (any(p == site and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(site))
        print(hex(site), op, arg)
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CASES:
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
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
