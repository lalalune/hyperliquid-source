"""RE-001. Two JSON StrRead map arms under EpochValues and Vault."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild, unwind

EPOCH, VAULT = 0x3725250, 0x372b480
CASES = {
    EPOCH: ('Round', 'CSigner', 0x4010a80, 0x4010f24, 0x7c3166, b'round_to_val',
            0x4010f7d, 0x3c7f760, 0x3c7f992, 0x372526a),
    VAULT: ('User', 'VaultUserState', 0x3feb630, 0x3fecc88, 0x7c1986, b'user_states',
            0x3fece91, 0x3c77a10, 0x3c77c42, 0x372b49b),
}
FIELDS = {
    EPOCH: [0x3f479f0, 0x3f4c9b0, 0x3fc8200, 0x64e6848, 0x3ef1a90, 0x392ea10,
            0x64df4a0, 0x3cb2240, 0x79dce8, 0x46f3240, 0x3ef1a90, 0x647dd08,
            0x64df520, 0x392ea10, 0x64df4c0, 0x36d38f0, 0x64df4c0, 0x392ea10,
            0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    VAULT: [0x3f479f0, 0x421a240, 0x3f49400, 0x64e66c8, 0x3cbf2b0,
            0x64df4a0, 0x79dce8, 0x46f3240, 0x64df4a0, 0x63f0a50],
}
GOT = {0x64e6848: 0x43bbe20, 0x64e66c8: 0x43bc2f0, 0x64df4a0: 0x635de30,
       0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}


def check_data(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest == 0x79dce8:
        assert obj.bytes(i)[off:off+13] == t.read(dest, 13) == b'duplicate key'
        return 'duplicate key'
    assert dest == 0x647dd08 and size == 24 and t.rel[dest] == 0x4365e0
    assert struct.unpack('<QII', t.read(dest+8, 16)) == (60, 570, 9)
    assert t.read(t.rel[dest], 60).endswith(b'serde_json/src/read.rs')
    k, path, add = obj.relocs[i][off]
    assert k == 1
    j, start, _ = obj.referent(path, add)
    n, line, col = struct.unpack_from('<QII', obj.bytes(i), off+8)
    path_bytes = obj.bytes(j)[start:start+n]
    assert len(path_bytes) == n and path_bytes.endswith(
        b'serde_json-1.0.154/src/read.rs'), 'truncated source path'
    print('read.rs compiled vs target', line, col, 570, 9)
    return dict(file='read.rs', compiled=[line, col], target=[570, 9])


def compare(t, target, frames, base):
    visitors, defs, functions = {}, {}, {}
    for path in sorted((base/'jsonmodel').glob('jmaps.jmaps.*.rcgu.o')):
        obj = c.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(x in fn[0] for x in ('4Rows', 'visit_map', 'serde_json')):
                for a, (key, value, *_) in CASES.items():
                    if key in fn[0] and value in fn[0]:
                        assert a not in visitors
                        visitors[a] = obj, fn, digest(path.read_bytes())
    pool, rows = bytearray(), []
    for a, (key, value, *_) in CASES.items():
        obj, fn, obj_hash = visitors[a]
        symbol, = c.demangle([fn[0]])
        assert 'StrRead' in symbol
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        assert len(body) == len(code) == frames[a]['end']-a
        metrics = c.byte_progress.compare(body, code, rel)
        assert metrics['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]
        constants, names, helpers = {}, [], {}
        for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS[a], strict=True):
            assert k in (2, 4, 9) and add == -4
            r.pop('symbol')
            if k == 2:
                names.append('data')
                constants[hex(dest)] = check_data(t, defs, obj, sym, dest)
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            va = dest
            if k == 9:
                va = GOT[dest]
                assert t.rel[dest] == va
            if va == 0x63f0a50:
                assert name == target.plt_import(va) == '_Unwind_Resume'
                continue
            assert va in t.fde
            if name in functions and hex(va) not in helpers:
                if isinstance(sym['st_shndx'], int):
                    helper, = [x for x in obj.funcs if x[3] == sym['st_shndx'] and x[4] == sym['st_value']]
                else:
                    helper, = functions[name]
                src, actual = helper[1], target.body(va)
                info = dict(compiled=len(src), target=len(actual), source_sha256=digest(src),
                            target_sha256=digest(actual))
                if len(src) == len(actual):
                    result = c.byte_progress.compare(src, actual, c.rows_for(helper))
                    info.update(qualified=result['relocation_qualified'], raw=result['raw_equal_bytes'])
                helpers[hex(va)] = info
                print('helper', hex(va), len(src), len(actual), info.get('qualified'), info.get('raw'))
        for va in ([0x3cb2240, 0x36d38f0] if a == EPOCH else [0x421a240, 0x3f49400]):
            assert helpers[hex(va)]['qualified']
        names = c.demangle(names)
        assert all(x in names[3] for x in ('grow_one', key, value))
        assert any('from_unique_rows' in n and key in n and value in n for n in names)

        def valid(buf):
            if len(buf) != len(body):
                return False
            bindings = [a+r['offset']+4+struct.unpack_from('<i', buf, r['offset'])[0] for r in rel]
            return bindings == FIELDS[a] and c.byte_progress.compare(body, buf, rel)['relocation_qualified']

        assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
        assert not valid(t.read(a+1, len(code)))
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            assert not valid(changed)
        for j in (1, 2, 3):
            pos = rel[j]['offset']
            wrong = FIELDS[VAULT if a == EPOCH else EPOCH][j]
            changed = bytearray(code)
            struct.pack_into('<i', changed, pos, wrong-a-pos-4)
            assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
            assert not valid(changed)
            print('rejected cross-map field', hex(pos), hex(wrong))
        f = frames[a]
        lsda = unwind(t, f, obj, fn)
        print(hex(a), hex(f['fde']), obj_hash, len(body), metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'], len(rel), len(lsda)//2)
        rows.append(dict(start=a, end=f['end'], component='foundation', dependency=None,
                         offset=len(pool), symbol='L1Map JSON (model) ' + symbol,
                         body_sha256=digest(body), target_body_sha256=digest(code), object_sha256=obj_hash,
                         relocations=rel, names=names, destinations=list(map(hex, FIELDS[a])),
                         constants=constants, helper_checks=helpers, exception_table=lsda,
                         **{k: f[k] for k in ('cie','fde','lsda')}, **metrics))
        pool.extend(body)
    doc = dict(target_sha256=c.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows), windows=rows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frames = {f['start']: f for f in records}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (_, _, parent, lea, dest, text, call, caller, site, flag) in CASES.items():
        assert cies[frames[a]['cie']]['personality_slot'] == 0x64efa28
        ins = list(md.disasm_lite(target.body(parent), parent))
        assert (call, 5, 'call', hex(caller)) in ins
        assert any(x == lea and n == 7 and m == 'lea' and 'rip' in op for x, n, m, op in ins)
        assert lea + 7 + struct.unpack('<i', t.read(lea + 3, 4))[0] == dest
        assert t.read(dest, len(text)) == text
        assert (site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)
        assert any(x == flag and m == 'mov' and op.endswith(', dl')
                   for x, _, m, op in md.disasm_lite(target.body(a), a))
        print(hex(parent), hex(lea), text.decode(), hex(call), hex(caller), hex(site), hex(a))
    assert (0x3f49490, 5, 'call', '0x4010050') in md.disasm_lite(target.body(0x3f49400), 0x3f49400)
    assert t.rel[0x647b3a8] == 0x457600 and t.read(0x457600, 32) == b'struct UserState with 4 elements'
    ins = list(md.disasm_lite(target.body(0x4010050), 0x4010050))
    for site, dest, text in [(0x4010800, 0x647b3a8, None), (0x4010970, 0x7c1b67, b'n'),
                             (0x4010979, 0x7c1b69, b'l'), (0x4010982, 0x7c1b66, b'o'),
                             (0x401098b, 0x7c1b68, b'v')]:
        assert any(x == site and n == 7 and m == 'lea' and 'rip' in op for x, n, m, op in ins)
        assert site + 7 + struct.unpack('<i', t.read(site + 3, 4))[0] == dest
        if text:
            assert t.read(dest, 1) == text
        print('UserState', hex(site), hex(dest), text or b'descriptor')
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    assert first == second
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
