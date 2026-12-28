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


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 foundation — MessagePack maps for Exchange, Half and ReferenceOracle', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference c63211e846. Can the missing map arms of three dispatchers', 'be distinguished from their sequence arms and from the spot market?', 'Static analysis of three complete ELF .text FDEs. Ends are exclusive.', '', '| VA range | FDE | Caller → call site | Row | Raw | Outside fields | RELAs | LSDA bytes |', '|---|---|---|---:|---:|---:|---:|---:|', '| 0x37293f0..0x3729935 | 0x1202988 | 0x3366c00 → 0x3366d35 | 56 | 1302/1349 | 1301/1301 | 12 | 24 |', '| 0x3729940..0x3729e2e | 0x12029dc | 0x32f0c80 → 0x32f0db5 | 136 | 1188/1262 | 1186/1186 | 19 | 64 |', '| 0x372d620..0x372daeb | 0x1203068 | 0x31e31c0 → 0x31e32f5 | 72 | 1153/1227 | 1151/1151 | 19 | 64 |', '', '## Evidence and interpretation', '', 'check.py checks two levels of calls, the parent derive descriptors', 'and their dynamic pointers. The three map paths use the same', '`duplicate key` text at 0x79dce8. The hint comparisons agree with', 'floor(1 MiB / row size). The zero-count branches skip allocation at', '0x372944a, 0x3729999 and 0x372d67d. See offline.log for both builds.', '', '* Exchange calls the first dispatcher at 0x32ce3e7. Its map arm', '  loads User at 0x45a0ec, calls 0x2f660a0 for the key and 0x313f840', '  for the value. The key qualifies separately. The latter address', '  is the EvmUserState reader in RE-002-node115-elf-rmp-struct-readers', "  and the value call in RE-001-map-evm-state-378eb40. That packet's", '  sequence arm and this map share conversion at 0x3cbf7f0. The model', '  uses User with a defaulted g, t, b, T record and the RE-008 nested', '  Time. Omitting the library append consumer yields 1348 bytes, with', "  a direct growth call instead of the target's indirect call.", '* Half calls the second at 0x3320697. Its map calls the numeric reader', '  through 0x64e2578 to 0x33ed210 and the Level reader at 0x31aa9b0.', '  The signed transparent key follows the numeric evidence in', '  RE-001-node115-foundation-spot-level-map. The compiled PerpMarket', "  instance has the same unlinked text as that packet's SpotMarket", '  instance. Four different references distinguish the target bodies.', '  Growth uses a different slot for the same function. Conversion', '  and vector drop agree with the perpetual JSON reader in', '  RE-001-node115-foundation-json-level-rows. The common key reader', '  alone cannot establish the market.', '* ReferenceOracle calls the third at 0x323ac0c. Its map passes the', '  18-byte name ReferenceOracleKey and two variants at 0x372d716', '  through 0x372d739. Table 0x6468a88 resolves to s then p, each', "  length one, at 0x79cc47 and 0x79c5d4. The compiler's two absolute", '  data relocations and both lengths agree. Conversion at 0x3cb81c0', '  and the three cleanup calls agree with the sequence arm at', '  0x37727e0 in RE-001-node115-foundation-stream-rows. This supports', '  its MedianStreamTracker<Px> inference.', '', '| Perpetual field | Role | Perpetual | Spot |', '|---|---|---|---|', '| +0x19f | value | 0x31aa9b0 | 0x30cd250 |', '| +0x348 | growth slot | 0x64e6720 | 0x64e6978 |', '| +0x376 | conversion | 0x3cb8970 | 0x3cb3d30 |', '| +0x4dc | vector drop | 0x36d3010 | 0x36d4140 |', '', '## Comparison and limitations', '', 'Three distinct post-ThinLTO STT_FUNCs qualify, zero fully raw, zero', 'unmatched in this sample. Of 3838 bytes, 3643 agree raw and 3638/3638', 'agree outside 50 disjoint four-byte PC32, PLT32 or GOTPCREL operands', 'with addend -4. bodies.bin contains only compiled text. census.json', 'records hashes, differing offsets, symbols, fields, target destinations,', 'helper results and unwind bytes. Replay checks GOT bindings, memcpy,', 'resume PLT, CFI and LSDA via the JSON time packet. CFI excludes the', 'personality, CIE delta, initial PC and LSDA address fields. The CIE', 'personality slot and referenced records are checked separately.', 'All single low-bit flips including operands, shifted windows, truncation', 'and extension fail the combined check. Each spot substitution passes', 'masking alone and fails destination validation.', '', 'The User reader, duplicate error constructor and several drops', 'qualify outside their own fields. Value reader extents still differ', '(5562/5636, 9304/7014 and 7088/5161 compiled/target). The perpetual conversion at', '0x3cb8970 qualifies at 419/462 raw after retaining a library collection', 'consumer. Without it a direct call replaces an indirect call and the', 'extent is 461 bytes. The EVM conversion remains 446/441 (447 with a', 'library collection consumer), including integer SIMD moves in place', "of the target's floating-point moves. The oracle conversion, enum", 'reader and vector destructor also differ in size. Unresolved external helper bodies, recursive bindings,', 'data, vtables, original nominal types, link and whole-ELF identity', 'remain open. No additional helper, spot, sequence or gate credit.', 'Next isolate the extra SIMD prefixes in the EVM conversion.', '', '## Reproduce', '', 'From the repository root on Linux x86-64. Use two empty directories,', 'rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools', '0.33, Capstone 5.0.7 and GNU binutils 2.42. build.sh uses the locked', 'offline stream probe for the oracle and dependencies. It reuses its', 'MIT Rows visitor for main.rs, with the library in rows.rs importing', 'the signed Price probe. Release ThinLTO, overflow checks, v0 symbols', 'and 16 units for the visitors. No candidate or capture executes.', '', '```sh', 'p=research/work-items/RE-001-foundation-rmp-maps-37293f0', 'bash "$p/build.sh" work/map20a', 'bash "$p/build.sh" work/map20b', 'python3 -B "$p/check.py" work/map20a work/map20b >work/map20.log', 'cmp "$p/offline.log" work/map20.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', '```', '', 'Use --write on check.py for initial generation, then --register in', 'place of --verify on the census command. --reuse on build.sh uses', 'a prebuilt stream probe in that same directory.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['f59c5a3635aa90f7a15b3fa5a25be78fc53ee2b4b5e3d29e7ae723e85660eb2c  README.md', 'e7c1289615df99db3f1782112d38226dbaa82f3702083baa82762d1cd117d602  build.sh', 'f61f8b3acd6f2ed3cc1b35dd0c9720649ffe328daa1f12939549327a0c43d1c8  main.rs', 'b7703bbeadc170a6fc23bfa7f1c5fb7f24269ba2347a6c5ca8971ac15b8ebeab  rows.rs', '049a677c358b892a939c33d312b9482ced4b2fd65189c20afbc187a698b1b482  plan.json', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '881a9f9a7d338773e4fa02d8e193f9860b25e12f67bb711bb4c41511dda4102e  bodies.bin', '0ee4924a63a2b7b54f110cda5a505102235a2ba85a6b1f86ad4ec8395a2378f4  census.json', '16be90d012f83fe84a93d5ca7b66b09ffa254383e86071c91077518daf88e774  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def data(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest]
        assert obj.bytes(i)[off:off+len(expected)] == t.read(dest, len(expected)) == expected
        return expected.decode()
    if dest == 0x6468a88:
        strings = [(0x79cc47, b's'), (0x79c5d4, b'p')]
        assert size == 32
    else:
        assert dest == 0x64622f0 and size == 24
        assert obj.bytes(i)[off+16:off+24] == t.read(dest+16, 8) == struct.pack('<Q', 37)
        strings = [(0x7930c4, b'failed to fill whole buffer')]
    for n, (pointer, expected) in enumerate(strings):
        x, y = off + 16*n, dest + 16*n
        k, ref, add = obj.relocs[i][x]
        assert k == 1 and t.rel[y] == pointer
        j, start, _ = obj.referent(ref, add)
        assert obj.bytes(i)[x+8:x+16] == t.read(y+8, 8) == struct.pack('<Q', len(expected))
        assert obj.bytes(j)[start:start+len(expected)] == t.read(pointer, len(expected)) == expected
    return [(hex(p), s.decode()) for p, s in strings]


def targets(a, body, rel):
    return [a + r['offset'] + 4 + struct.unpack_from('<i', body, r['offset'])[0] for r in rel]


def controls(a, code, body, rel):
    def valid(buf):
        return (len(buf) == len(body) and targets(a, buf, rel) == FIELDS[a]
                and c.byte_progress.compare(body, buf, rel)['relocation_qualified'])
    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    if a == PERP:
        spot = (ITEMS / 'RE-001-node115-foundation-spot-level-map/bodies.bin').read_bytes()
        assert spot == body
        prior = json.loads((ITEMS / 'RE-001-node115-foundation-spot-level-map/census.json').read_text())
        other = [int(pair[0], 16) for pair in prior['windows'][0]['bindings']]
        assert [i for i, (x, y) in enumerate(zip(other, FIELDS[a], strict=True)) if x != y] == [4, 5, 6, 16]
        for index, wrong in [(4, 0x30cd250), (5, 0x64e6978), (6, 0x3cb3d30), (16, 0x36d4140)]:
            assert wrong == other[index]
            changed = bytearray(code)
            pos = rel[index]['offset']
            struct.pack_into('<i', changed, pos, wrong-a-pos-4)
            assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
            assert not valid(changed)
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
                        assert a not in visitors
                        visitors[a] = obj, fn, digest(path.read_bytes())
    return defs, functions, visitors


def compare(t, target, frames, base):
    local = objects((base/'model').glob('maps.maps.*.rcgu.o'))
    stream = objects((base/'x86_64-unknown-linux-gnu/release/deps').glob('row_reads-*.row_reads.*.rcgu.o'))
    ctrl = objects((base/'control').glob('maps.maps.*.rcgu.o'))[2]
    assert len(ctrl[EVM][1][1]) == 1348 and ctrl[PERP][1][1] == local[2][PERP][1][1]
    print('no EVM append', len(ctrl[EVM][1][1]), digest(ctrl[EVM][1][1]))
    pool, windows = bytearray(), []
    for a, (model, caller, site, stride, branch, skip) in CASES.items():
        defs, functions, visitors = stream if a == ORACLE else local
        obj, fn, obj_hash = visitors[a]
        symbol, = c.demangle([fn[0]])
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        assert len(body) == len(code) == frames[a]['end'] - a
        assert targets(a, code, rel) == FIELDS[a]
        metrics = c.byte_progress.compare(body, code, rel)
        assert metrics['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]
        assert not c.byte_progress.compare(body, t.read(a+1, len(code)), rel)['relocation_qualified']
        controls(a, code, body, rel)
        constants, names, helpers = {}, [], {}
        for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS[a], strict=True):
            assert k in (2, 4, 9) and add == -4
            r.pop('symbol')
            if k == 2:
                names.append('data')
                constants[hex(dest)] = data(t, defs, obj, sym, dest)
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            if dest == 0x64df508:
                assert k == 9 and name == target.imports[dest] == 'memcpy'
                continue
            va = dest
            if k == 9:
                va = GOT[dest]
                assert t.rel[dest] == va
            if va == 0x63f0a50:
                assert name == target.plt_import(va) == '_Unwind_Resume'
                continue
            assert va in t.fde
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
        assert any('grow_one' in n and model in n for n in names)
        assert any('from_unique_rows' in n and model in n for n in names)
        if a == PERP:
            assert helpers["0x3cb8970"]["qualified"] and helpers["0x3cb8970"]["raw"] == 419
            assert 'NonZero<i64>' in names[3] and 'PerpMarket' in names[4]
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
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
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
        assert (call, 5, 'call', hex(CASES[a][1])) in ins
        assert any(x == lea and n == 7 and m == 'lea' and 'rip' in op for x, n, m, op in ins)
        assert lea + 7 + struct.unpack('<i', t.read(lea + 3, 4))[0] == slot
        assert t.read(slot+8, 8) == struct.pack('<Q', len(text))
        assert t.read(t.rel[slot], len(text)) == text
        print(hex(parent), hex(call), hex(lea), hex(slot), hex(t.rel[slot]), text.decode())
    for a, (_, caller, site, stride, branch, skip) in CASES.items():
        assert cies[frames[a]['cie']]['personality_slot'] == 0x64efa28
        assert (site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)
        ins = list(md.disasm_lite(target.body(a), a))
        assert (branch, 2, 'je', hex(skip)) in ins
        assert any(m == 'cmp' and op.endswith(', ' + hex((1 << 20)//stride)) for _, _, m, op in ins)
        print(hex(site), 'calls', hex(a), 'cap', (1 << 20)//stride, 'zero hint', hex(skip))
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
