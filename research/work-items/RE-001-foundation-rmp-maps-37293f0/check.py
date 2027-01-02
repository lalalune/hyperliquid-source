"""RE-001, node #115. Compare the map arms of three ReadRefReader dispatchers."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS / 'RE-001-node115-foundation-json-time'))
from replay import census as c, digest, eh_frame_records, rebuild, unwind

EVM, PERP, ORACLE = 0x37293f0, 0x3729940, 0x372d620
# Type fragment, caller, call site, row size, zero-hint branch and destination.
CASES = {
    EVM: ('EvmUserState', 0x3366c00, 0x3366d35, 56, 0x3729428, 0x372944a),
    PERP: ('PerpMarket', 0x32f0c80, 0x32f0db5, 136, 0x3729972, 0x3729999),
    ORACLE: ('ReferenceOracleKey', 0x31e31c0, 0x31e32f5, 72, 0x372d653, 0x372d67d),
}
# Exact PC-relative destinations, before any dynamic relocation.
FIELDS = {
    EVM: [0x64df480, 0x64df498, 0x45a0ec, 0x2f660a0, 0x313f840, 0x64e6638,
          0x3cbf7f0, 0x64df4a0, 0x79dce8, 0x30466c0, 0x64df4a0, 0x63f0a50],
    PERP: [0x64df480, 0x64df498, 0x64df508, 0x64e2578, 0x31aa9b0, 0x64e6720,
           0x3cb8970, 0x64622f0, 0x3da3510, 0x64df4a0, 0x79dce8, 0x30466c0,
           0x64df4a0, 0x63f0a50, 0x36d0ba0, 0x64df4c0, 0x36d3010, 0x63f0a50, 0x64df4c0],
    ORACLE: [0x64df480, 0x64df498, 0x79d2af, 0x6468a88, 0x2f35e60, 0x30f0ee0,
             0x64e6988, 0x3cb81c0, 0x3da7270, 0x64df4a0, 0x79dce8, 0x30466c0,
             0x64df4a0, 0x63f0a50, 0x36d76f0, 0x64df4c0, 0x36d8f30, 0x63f0a50, 0x64df4c0],
}
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x64e6638: 0x43bbe90, 0x64e6720: 0x43bcc20,
       0x64e6988: 0x43bc2f0, 0x64e2578: 0x33ed210}
TEXT = {0x45a0ec: b'User', 0x79dce8: b'duplicate key', 0x79d2af: b'ReferenceOracleKey'}


def data(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest]
        if not (obj.bytes(i)[off:off+len(expected)] == t.read(dest, len(expected)) == expected):
            raise AssertionError()
        return expected.decode()
    if dest == 0x6468a88:
        strings = [(0x79cc47, b's'), (0x79c5d4, b'p')]
        if not (size == 32):
            raise AssertionError()
    else:
        if not (dest == 0x64622f0 and size == 24):
            raise AssertionError()
        if not (obj.bytes(i)[off+16:off+24] == t.read(dest+16, 8) == struct.pack('<Q', 37)):
            raise AssertionError()
        strings = [(0x7930c4, b'failed to fill whole buffer')]
    for n, (pointer, expected) in enumerate(strings):
        x, y = off + 16*n, dest + 16*n
        k, ref, add = obj.relocs[i][x]
        if not (k == 1 and t.rel[y] == pointer):
            raise AssertionError()
        j, start, _ = obj.referent(ref, add)
        if not (obj.bytes(i)[x+8:x+16] == t.read(y+8, 8) == struct.pack('<Q', len(expected))):
            raise AssertionError()
        if not (obj.bytes(j)[start:start+len(expected)] == t.read(pointer, len(expected)) == expected):
            raise AssertionError()
    return [(hex(p), s.decode()) for p, s in strings]


def targets(a, body, rel):
    return [a + r['offset'] + 4 + struct.unpack_from('<i', body, r['offset'])[0] for r in rel]


def controls(a, code, body, rel):
    def valid(buf):
        return (len(buf) == len(body) and targets(a, buf, rel) == FIELDS[a]
                and c.byte_progress.compare(body, buf, rel)['relocation_qualified'])
    if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
        raise AssertionError()
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not valid(changed)):
            raise AssertionError()
    if a == PERP:
        spot = (ITEMS / 'RE-001-node115-foundation-spot-level-map/bodies.bin').read_bytes()
        if not (spot == body):
            raise AssertionError()
        prior = json.loads((ITEMS / 'RE-001-node115-foundation-spot-level-map/census.json').read_text())
        other = [int(pair[0], 16) for pair in prior['windows'][0]['bindings']]
        if not ([i for i, (x, y) in enumerate(zip(other, FIELDS[a], strict=True)) if x != y] == [4, 5, 6, 16]):
            raise AssertionError()
        for index, wrong in [(4, 0x30cd250), (5, 0x64e6978), (6, 0x3cb3d30), (16, 0x36d4140)]:
            if not (wrong == other[index]):
                raise AssertionError()
            changed = bytearray(code)
            pos = rel[index]['offset']
            struct.pack_into('<i', changed, pos, wrong-a-pos-4)
            if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
            if not (not valid(changed)):
                raise AssertionError()
            print('rejected spot substitution', hex(pos), hex(wrong))


def objects(paths):
    defs, functions, visitors = {}, {}, {}
    for path in sorted(paths):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(x in fn[0] for x in ('4Rows', 'visit_map', 'rmp_serde')):
                for a, (model, *_) in CASES.items():
                    if model in fn[0]:
                        if not (a not in visitors):
                            raise AssertionError()
                        visitors[a] = obj, fn, digest(path.read_bytes())
    return defs, functions, visitors


def compare(t, target, frames, base):
    local = objects((base/'model').glob('maps.maps.*.rcgu.o'))
    stream = objects((base/'x86_64-unknown-linux-gnu/release/deps').glob('row_reads-*.row_reads.*.rcgu.o'))
    ctrl = objects((base/'control').glob('maps.maps.*.rcgu.o'))[2]
    if not (len(ctrl[EVM][1][1]) == 1348 and ctrl[PERP][1][1] == local[2][PERP][1][1]):
        raise AssertionError()
    print('no EVM append', len(ctrl[EVM][1][1]), digest(ctrl[EVM][1][1]))
    pool, windows = bytearray(), []
    for a, (model, caller, site, stride, branch, skip) in CASES.items():
        defs, functions, visitors = stream if a == ORACLE else local
        obj, fn, obj_hash = visitors[a]
        symbol, = c.demangle([fn[0]])
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        if not (len(body) == len(code) == frames[a]['end'] - a):
            raise AssertionError()
        if not (targets(a, code, rel) == FIELDS[a]):
            raise AssertionError()
        metrics = c.byte_progress.compare(body, code, rel)
        if not (metrics['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        if not (not c.byte_progress.compare(body, t.read(a+1, len(code)), rel)['relocation_qualified']):
            raise AssertionError()
        controls(a, code, body, rel)
        constants, names, helpers = {}, [], {}
        for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS[a], strict=True):
            if not (k in (2, 4, 9) and add == -4):
                raise AssertionError()
            r.pop('symbol')
            if k == 2:
                names.append('data')
                constants[hex(dest)] = data(t, defs, obj, sym, dest)
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            if dest == 0x64df508:
                if not (k == 9 and name == target.imports[dest] == 'memcpy'):
                    raise AssertionError()
                continue
            va = dest
            if k == 9:
                va = GOT[dest]
                if not (t.rel[dest] == va):
                    raise AssertionError()
            if va == 0x63f0a50:
                if not (name == target.plt_import(va) == '_Unwind_Resume'):
                    raise AssertionError()
                continue
            if not (va in t.fde):
                raise AssertionError()
            if name in functions:
                if isinstance(sym["st_shndx"], int):
                    helper, = [x for x in obj.funcs if x[3] == sym["st_shndx"] and x[4] == sym["st_value"]]
                elif len(functions[name]) == 1:
                    helper, = functions[name]
                else:
                    print("ambiguous helper", hex(va), len(functions[name]))
                    continue
                src, actual = helper[1], target.body(va)
                check = dict(compiled=len(src), target=len(actual), source_sha256=digest(src),
                             target_sha256=digest(actual))
                if len(src) == len(actual):
                    result = c.byte_progress.compare(src, actual, c.rows_for(helper))
                    check.update(qualified=result['relocation_qualified'], raw=result['raw_equal_bytes'])
                helpers[hex(va)] = check
                print('helper', hex(va), len(src), len(actual), check.get('qualified'), check.get('raw'))
        names = c.demangle(names)
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if a == PERP:
            if not (helpers["0x3cb8970"]["qualified"] and helpers["0x3cb8970"]["raw"] == 419):
                raise AssertionError()
            if not ('NonZero<i64>' in names[3] and 'PerpMarket' in names[4]):
                raise AssertionError()
        frame = frames[a]
        lsda = unwind(t, frame, obj, fn)
        print(hex(a), obj_hash, len(body), metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'], len(rel), len(lsda)//2, constants)
        windows.append(dict(start=a, end=frame['end'], component='foundation', dependency=None,
                            offset=len(pool), symbol='L1Map MessagePack (model) ' + symbol,
                            body_sha256=digest(body), target_body_sha256=digest(code), object_sha256=obj_hash,
                            caller=hex(caller), site=hex(site), relocations=rel, names=names,
                            destinations=list(map(hex, FIELDS[a])), constants=constants,
                            helper_checks=helpers, exception_table=lsda,
                            **{k: frame[k] for k in ('cie','fde','lsda')}, **metrics))
        pool.extend(body)
    doc = dict(target_sha256=c.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frames = {f['start']: f for f in records}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, parent, call, lea, slot, text in [
        (EVM, 0x32caf70, 0x32ce3e7, 0x32cb87b, 0x6464800, b'struct Exchange with 59 elements'),
        (PERP, 0x33204b0, 0x3320697, 0x3320e04, 0x64642d0, b'struct Half with 1 element'),
        (ORACLE, 0x323a950, 0x323ac0c, 0x323b7b6, 0x6464930, b'struct ReferenceOracle with 4 elements'),
    ]:
        ins = list(md.disasm_lite(target.body(parent), parent))
        if not ((call, 5, 'call', hex(CASES[a][1])) in ins):
            raise AssertionError()
        if not (any(x == lea and n == 7 and m == 'lea' and 'rip' in op for x, n, m, op in ins)):
            raise AssertionError()
        if not (lea + 7 + struct.unpack('<i', t.read(lea + 3, 4))[0] == slot):
            raise AssertionError()
        if not (t.read(slot+8, 8) == struct.pack('<Q', len(text))):
            raise AssertionError()
        if not (t.read(t.rel[slot], len(text)) == text):
            raise AssertionError()
        print(hex(parent), hex(call), hex(lea), hex(slot), hex(t.rel[slot]), text.decode())
    for a, (_, caller, site, stride, branch, skip) in CASES.items():
        if not (cies[frames[a]['cie']]['personality_slot'] == 0x64efa28):
            raise AssertionError()
        if not ((site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)):
            raise AssertionError()
        ins = list(md.disasm_lite(target.body(a), a))
        if not ((branch, 2, 'je', hex(skip)) in ins):
            raise AssertionError()
        if not (any(m == 'cmp' and op.endswith(', ' + hex((1 << 20)//stride)) for _, _, m, op in ins)):
            raise AssertionError()
        print(hex(site), 'calls', hex(a), 'cap', (1 << 20)//stride, 'zero hint', hex(skip))
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        if not ((HERE/name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
