"""RE-001. Two JSON StrRead map arms under DeployerState and Hip3Schema."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild, unwind

OUTCOME, HIP = 0x3728550, 0x372dcf0
CASES = {
    OUTCOME: ('OutcomeSubDeployerActionVariant', 'BTreeSet', 0x4102fb0, 0x4103c8c,
              0x647d640, b'struct DeployerState with 5 elements', 0x4103600,
              0x3c81ab0, 0x3c81ce2, 0x372856e),
    HIP: ('Hip3DeployActionVariant', 'BTreeSet', 0x3ffbbf0, 0x3ffc75c,
          0x647b388, b'struct Hip3Schema with 7 elements', 0x3ffc3db,
          0x3c9abb0, 0x3c9ade2, 0x372dd0e),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · DeployerState and Hip3Schema JSON map visitors', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Static comparison of two foundation map visitors. No target execution.', '', '## ELF observations', '', '| Parent descriptor | Parent call | Dispatcher and call | Map FDE interval | FDE record |', '|---|---|---|---|---|', '| DeployerState, five elements, slot 0x647d640 | 0x4103600 | 0x3c81ab0 at 0x3c81ce2 | [0x3728550,0x3728916) | 0x1202838 |', '| Hip3Schema, seven elements, slot 0x647b388 | 0x3ffc3db | 0x3c9abb0 at 0x3c9ade2 | [0x372dcf0,0x372e0b6) | 0x1203110 |', '', 'The parent functions at 0x4102fb0 and 0x3ffbbf0 load the descriptors at', '0x4103c8c and 0x3ffc75c. Both map entries save DL at +0x1e. Each tests', 'for a key via 0x3f479f0, reads values via 0x3fcd5d0 and references the', '13 bytes of duplicate key at 0x79dce8. Three of 22 references separate', 'the two full STT_FUNCs. Offsets below start at the displacement.', '', '| Offset | Model | DeployerState | Hip3Schema |', '|---|---|---|---|', '| +0xbd | enum key | 0x3d39490 | 0x44ff5f0 |', '| +0x183 | row growth GOT slot | 0x64e6910 | 0x64e6700 |', '| +0x2de | from_unique_rows | 0x3cc08e0 | 0x3cb9cd0 |', '', 'RE-010-node115-sub-deployer-table-decode lists 0x372dcf0 among', 'the callers of 0x3cb9cd0. The parent chain above extends that result', 'to Hip3Schema. The same parent loads sub_deployers at 0x3ffd53b', 'from 0x7c1b36.', '', 'Both growth slots resolve to 0x43bbe20. The vector cleanup at +0x370', 'even shares the Hip3 drop symbol in the compiled object. Substituting', 'each of the three differing fields in each direction passes the masked', 'comparison and fails the destination check. Truncating, extending,', 'shifting the start by one or flipping the low bit at any byte fails.', '', '## Reconstruction and limits', '', 'The model pairs OutcomeSubDeployerActionVariant or Hip3DeployActionVariant', "with BTreeSet<User>. It adapts the repository's MIT epoch/vault JSON", 'visitor and checker, RE-008-alt-oracle-hip3-template types and', 'RE-001-i3920-hip3-check-and-subdeployers action layout. The Serde model', 'retains two JSON entry paths, library append and collection, and consuming', 'set iteration in both directions. Keeping a MessagePack consumer and', '16 units gave a 694-byte visitor with out-of-line slice cleanup. The', 'four-unit JSON build inlines the 32-byte row walk. It calls dying_next', 'at 0x39094e0 and uses 0x3935f50 on unwind. These helper bodies (938 and', '139 bytes), vector drop at 0x36d29c0 and both enum readers (715 and', '1084 bytes) also qualify by relocation mask. No helper credit.', '', 'Distinct symbols in separate sections have identical unlinked text', 'and different bindings. Each covers one 966-byte target interval once.', 'Neither is raw equal. Together 1776/1932 raw bytes match, 1756/1756', 'outside 44 disjoint four-byte ELF PC32, PLT32 or GOTPCREL fields with', 'addend -4. census.json and bodies.bin retain differences, fields,', 'symbols, destinations, source bytes and hashes. offline.log records', 'both builds. The JSON time replay compares CFI excluding personality,', 'CIE delta, initial PC and LSDA pointer, checking personality slot and', '80 LSDA bytes per function separately.', '', 'Exact source types and wire names remain inferred. The value reader', 'is 1061 vs 1351 bytes, peek_error 61 vs 102 and the two collectors', '835 vs 706 and 618 vs 487. Panic Location references read.rs line', '597 column 9 vs target line 570 column 9. Next isolate the set reader', 'at 0x3fcd5d0. Nested calls, data, vtables, complete unwind, linker', 'identity and the component gate remain open.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2).', 'Use empty output directories. The stream build uses locked offline', 'dependencies. Pass --reuse to build.sh for existing independent stream', 'builds. The final crate uses opt-level 3, overflow checks, v0 mangling,', 'ThinLTO and four units. Only compiler objects are compared. Library', 'metadata differed between directories while all six rows archive', 'object members and the emitted binary-crate objects agreed.', '', '```sh', 'p=research/work-items/RE-001-foundation-deployer-sets-3728550', 'bash "$p/build.sh" work/set20a', 'bash "$p/build.sh" work/set20b', 'python3 -B "$p/check.py" work/set20a work/set20b >work/set20.log', 'cmp "$p/offline.log" work/set20.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', '```', '', 'Generation uses --write on check.py and --register in place of --verify.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['b66888bac493085f994bdceb8d110b5d3be1d3740ea66290538a4e3cadf071cd  README.md', '8050ad7d67ba22ff18062a0f382096267ebb3d600c83cc3d63f77b3b25f14d14  build.sh', '5b8dca94c1a2de71a77463c6bcce4a120bb9f3a8b69e24fcf8d46ba4334ca945  main.rs', 'df0f4f28c6f9d90444b42099639427f3f0adb69ec4c000153477864ea1cd316d  rows.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '55dd382163e80eba6c1dd9267d0e47738dd664f13fc1146be698e871547b9c8e  plan.json', '7c4d113ec785258176df59972df6e839569b79f6a8f07366f5ddfe87f9c31ed6  bodies.bin', '314d3ebda61672968679f223d5f96abf9f5ff9a131ccea629109217281f20070  census.json', 'b708524ff79e17fafb3607b798a50f1bf6a05727c78e0925944245cc5a0f83f8  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def fields(key, grow, collect):
    return [0x3f479f0, key, 0x3fcd5d0, grow, 0x3ef1a90, 0x39094e0,
            0x64df4a0, collect, 0x79dce8, 0x46f3240, 0x3ef1a90, 0x647dd08,
            0x64df520, 0x3935f50, 0x64df4c0, 0x36d29c0, 0x64df4c0, 0x3935f50,
            0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0]


FIELDS = {
    OUTCOME: fields(0x3d39490, 0x64e6910, 0x3cc08e0),
    HIP: fields(0x44ff5f0, 0x64e6700, 0x3cb9cd0),
}
GOT = {0x64e6910: 0x43bbe20, 0x64e6700: 0x43bbe20, 0x64df4a0: 0x635de30,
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
    assert obj.bytes(j)[start:start+n].endswith(b'serde_json-1.0.154/src/read.rs')
    print('read.rs compiled vs target', line, col, 570, 9)
    return dict(file='read.rs', compiled=[line, col], target=[570, 9])


def compare(t, target, frames, base):
    visitors, defs, functions = {}, {}, {}
    for path in sorted((base/'setmodel').glob('dmaps.dmaps.*.rcgu.o')):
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
        for va in (FIELDS[a][1], 0x39094e0, 0x3935f50, 0x36d29c0):
            assert helpers[hex(va)]['qualified']
        names = c.demangle(names)
        assert 'deserialize_enum' in names[1] and key in names[1]
        assert 'BTreeSet' in names[2] and 'User' in names[2]
        assert 'dying_next' in names[5] and 'User' in names[5]
        assert names[13] == names[17] and 'Drop' in names[13]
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
        for j in (1, 3, 7):
            pos = rel[j]['offset']
            wrong = FIELDS[HIP if a == OUTCOME else OUTCOME][j]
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
    assert [i for i, (x, y) in enumerate(zip(rows[0]['names'], rows[1]['names'])) if x != y] == [1, 3, 7]
    assert [i for i, (x, y) in enumerate(zip(FIELDS[HIP], FIELDS[OUTCOME])) if x != y] == [1, 3, 7]
    assert rows[0]['relocations'] == rows[1]['relocations']
    assert pool[:966] == pool[966:]
    assert visitors[OUTCOME][1][0] != visitors[HIP][1][0]
    assert visitors[OUTCOME][1][3] != visitors[HIP][1][3]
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
        assert t.read(t.rel[dest], len(text)) == text
        assert (site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)
        assert any(x == flag and m == 'mov' and op.endswith(', dl')
                   for x, _, m, op in md.disasm_lite(target.body(a), a))
        print(hex(parent), hex(lea), text.decode(), hex(call), hex(caller), hex(site), hex(a))
    assert any(x == 0x3ffd53b and n == 7 and m == 'lea' and 'rip' in op
               for x, n, m, op in md.disasm_lite(target.body(0x3ffbbf0), 0x3ffbbf0))
    assert 0x3ffd542 + struct.unpack('<i', t.read(0x3ffd53e, 4))[0] == 0x7c1b36
    assert t.read(0x7c1b36, 13) == b'sub_deployers'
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
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
