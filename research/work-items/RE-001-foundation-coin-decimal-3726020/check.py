"""RE-001, #115. Follow both Unvalidated readers to typed extension diagnostics."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild, unwind

MAP = 0x3726020
DEST = [0x64df480, 0x7db279, 0x2f65080, 0x7db279, 0x2f52ce0, 0x64e6560,
        0x3cb4390, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x79dce8, 0x30466c0,
        0x64df498, 0x36cf290, 0x36d68b0, 0x63f0a50, 0x64df4a0, 0x36d68b0,
        0x63f0a50, 0x36d68b0, 0x63f0a50]
GOT = {0x64df480: 0x6355830, 0x64e6560: 0x43bc3d0, 0x64df4a0: 0x635de30,
       0x64df498: 0x141e264}
PATHS = [(2, 'PerpCoin', 0x64d200, 0x421ab40, 0x6483c08, 0x7c82e8),
         (4, 'DecimalString', 0x649b54, 0x421e8c0, 0x6483b58, 0x7c81b5)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 foundation — Which wrapped strings does 0x3726020 read?', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference dd2f2e06a8. Static analysis and Rust object comparison.', 'Coordinates are ELF virtual addresses. Register only the foundation', 'map visitor [0x3726020, 0x37263fc), FDE 0x1202448.', '', '## Evidence', '', 'The call at 0x327e495 inside 0x327e360 reaches a MessagePack map', 'visitor. Its hint cap at 0x372603f is 0x5555, floor(1 MiB / 48).', 'Zero skips allocation at 0x3726053. Both newtype reads use', 'Unvalidated at 0x7db279. Failure branches at 0x3726118 and 0x3726158', 'reach different cleanup paths. Conversion at 0x3726204 calls 0x3cb4390.', 'The duplicate branch at 0x3726220 goes to the duplicate key text load', 'at 0x3726377. The text lives at 0x79dce8.', '', 'The two reader objects have identical unlinked text. Each first', 'passes EDX = 1 to the same StringVisitor at 0x3220210. Distinct', 'jump tables and extension handlers distinguish them. Each handler', 'loads a different length-delimited diagnostic before invalid_length.', 'The model follows the descriptor pointers and the object data', 'relocations. Both tables have 18 checked relative entries.', '', '| Role | Call site → reader | Table | Extension | Descriptor → string | Text |', '|---|---|---|---|---|---|', '| Key | 0x372610a → 0x2f65080 | 0x64d200 | 0x421ab40 | 0x6483c08 → 0x7c82e8 | tuple struct PerpCoin with 1 element |', '| Value | 0x372614a → 0x2f52ce0 | 0x649b54 | 0x421e8c0 | 0x6483b58 → 0x7c81b5 | tuple struct DecimalString with 1 element |', '', 'These paths support Unvalidated<PerpCoin> to Unvalidated<DecimalString>,', 'with String inside both. A pair of wrapped bare strings also matched', 'the visitor in exploration, but used just one reader symbol. The', 'shared key path also refines the String layout observation in', 'RE-001-node115-foundation-unvalidated-integer-rows. The enclosing', 'action and any later checks on decimal values remain unresolved.', '', '## Implementation and comparison', '', 'main.rs and rows.rs adapt the MIT integer rows probe with distinct', 'derived newtypes. With a standalone String reader, both 697-byte', 'wrapper readers agree 678 raw and 677/677 outside fields. Without', 'that consumer both measure 692, missing the five-byte EDX argument', 'setup. The outer map alone still qualifies. Swapping the two targets', 'in the map passes masking and fails destination checks.', '', 'One complete STT_FUNC, 905/988 bytes equal raw and 904/904 outside', '21 actual four-byte PC32, PLT32 and GOTPCREL fields with addend -4.', 'Zero fully raw, one relocation-qualified, zero unmatched among the', 'registered cases. Single low-bit changes at every offset, one-byte', 'shift, extension and truncation fail. The JSON time checker verifies', 'CFI excluding the personality pointer, CIE reference, initial PC', 'and LSDA address, with the associated records, personality slot and', '28-byte LSDA checked separately.', '', 'census.json records fields, hashes, differences, destinations and', 'separate helper comparisons. bodies.bin is compiler output for the', 'map alone. Both 272-byte extension paths agree 248 raw and 248/248', 'outside fields. The shared string reader agrees 1735/1860 raw and', '1728/1728 outside fields. Its PC32 at +0xc5 has addend 896, the one', 'exception to -4 among the compared helpers. The two wrapper readers', 'are already action-wire entries and the shared string reader has', 'dependency credit. No helper, twin or gate credit here.', '', 'Both extension paths use the short-buffer record and vtable', '0x6483b20. The table header, method slot offset and target method', '0x5c4f180 are checked. The method body, recursive bindings, helper', 'unwind, allocator and linked data remain open. Next isolate the', '475 vs 473 byte conversion at 0x3cb4390.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,', 'LLVM 22.1.2), binutils 2.42, Python 3.12.3, Capstone 5.0.7 and', 'pyelftools 0.33. Use two empty directories. build.sh uses the', 'offline locked stream probe, release ThinLTO, overflow checks, v0', 'symbols and 16 codegen units. No candidate or capture executes.', '', '```sh', 'p=research/work-items/RE-001-foundation-coin-decimal-3726020', 'bash "$p/build.sh" work/coin20a', 'bash "$p/build.sh" work/coin20b', 'python3 -B "$p/check.py" work/coin20a work/coin20b >work/coin20.log', 'cmp "$p/offline.log" work/coin20.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', '```', '', 'Use --reuse on build.sh for existing stream builds, --write on', 'check.py for generation and --register in place of --verify for', 'initial registration.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7084b5e871676dee35ee26756a6032859c0cb28d6a8d1d62b9803589d9dc6498  README.md', '0a343cd21cae480938da6f3fb7bfefe7e963c4083e42d70809a6578aea704c61  build.sh', '4e1d6f94a10f8f929e8da268bed303d1897a4f9543ada4486a07d2fb01c1d51b  main.rs', 'c71b7e2974c742a0b7950ee06a5988faf96c79406938bcee632bbce57211ea49  rows.rs', '7284e707a72cb26656b85289052fef51d9fb710639c62dd3f45af8302bde8deb  plan.json', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '30e96f10b5bdb659bbb762612e0bfeda210f50269965988f0e746fe37ffa5352  bodies.bin', '25c6b8fc254137f49367dafab5d7a312b8cbcc32fd604a0609e55e2005604cf7  census.json', '9b73c172b70ad4e9aa8dea19d722dbda2486c1955349b1d13fe51bcebd9296e1  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def load(folder):
    defs, funcs, maps = {}, {}, []
    for path in sorted(folder.glob('umaps.umaps.*.rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append((obj, fn))
            if all(x in fn[0] for x in ('4Rows', 'visit_map', 'rmp_serde', 'Unvalidated')):
                maps.append((obj, fn))
    entry, = maps
    return defs, funcs, entry


def symbol(obj, fn, index):
    s = fn[2][index][2]
    return s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')


def bindings(code, a, rel):
    return [a+x['offset']+4+struct.unpack_from('<i', code, x['offset'])[0] for x in rel]


def compare(t, target, frame, base):
    defs, funcs, (obj, fn) = load(base/'unvalmodel')
    _, control, (alt, wrong) = load(base/'no_string')
    assert wrong[1] == fn[1]
    helpers = {}

    def qualify(unit, func, va, expected=None):
        code, body = target.body(va), func[1]
        assert len(code) == len(body)
        rel = c.rows_for(func)
        assert all(k in (2, 4, 9) for _, k, _, _ in func[2])
        extra = [(x, k, add) for x, k, _, add in func[2] if add != -4]
        assert extra == ([(0xc5, 2, 896)] if va == 0x3220210 else [])
        dest = bindings(code, va, rel)
        if expected:
            assert dest == expected
        metrics = c.byte_progress.compare(body, code, rel)
        assert metrics['relocation_qualified'] and not c.operand_check(t, unit, func, va)[1]
        print(hex(va), len(body), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'],
              len(rel), digest(body))
        if va != MAP:
            helpers[hex(va)] = dict(symbol=c.demangle([func[0]])[0], body_sha256=digest(body),
                                    target_sha256=digest(code), destinations=list(map(hex, dest)), relocations=rel, **metrics)
        return metrics

    metrics = qualify(obj, fn, MAP, DEST)
    for i, (_, kind, sym, _) in enumerate(fn[2]):
        dest = DEST[i]
        if kind == 2:
            owner, s = (obj, sym) if obj.referent(sym, 0) else defs[sym.name]
            j, start, _ = owner.referent(s, 0)
            literal = {0x7db279: b'Unvalidated', 0x79dce8: b'duplicate key'}[dest]
            assert owner.bytes(j)[start:start+len(literal)] == t.read(dest, len(literal)) == literal
        elif kind == 9:
            assert t.rel[dest] == GOT[dest] and GOT[dest] in t.fde
        elif dest == 0x63f0a50:
            assert symbol(obj, fn, i) == target.plt_import(dest) == '_Unwind_Resume'
        else:
            assert dest in t.fde
    for index, name, table, ext, desc, label in PATHS:
        va = DEST[index]
        (reader, call), = funcs[symbol(obj, fn, index)]
        (_, short), = control[symbol(alt, wrong, index)]
        assert name in c.demangle([call[0]])[0] and len(short[1]) == 692
        print(name, 'without standalone String', len(short[1]), digest(short[1]))
        qualify(reader, call, va, [0x3220210, 0x64622f0, 0x64622f0, table, ext])
        assert call[1][0x35:0x3a] == bytes.fromhex('ba01000000')
        i = call[2][3][2]['st_shndx']
        assert len(reader.relocs[i]) == 18
        for off in range(0, 72, 4):
            kind, sym, add = reader.relocs[i][off]
            assert kind == 2 and sym['st_shndx'] == call[3]
            x = struct.unpack('<i', t.read(table+off, 4))[0]
            assert 0 <= add-off == table+x-va < len(call[1])
        (unit, handler), = funcs[symbol(reader, call, 4)]
        qualify(unit, handler, ext, [0x64622f0, 0x3917280, desc, 0x6483b20, 0x2f7fe90, 0x37feb50])
        for j, pointer, text in [(0, 0x7930c4, b'failed to fill whole buffer'),
                                 (2, label, f'tuple struct {name} with 1 element'.encode())]:
            sym = handler[2][j][2]
            owner, s = (unit, sym) if unit.referent(sym, 0) else defs[sym.name]
            i, off, _ = owner.referent(s, 0)
            k, ref, add = owner.relocs[i][off]
            ix, pos, _ = owner.referent(ref, add)
            slot = desc if j == 2 else 0x64622f0
            assert k == 1 and t.rel[slot] == pointer
            assert owner.bytes(i)[off+8:off+16] == t.read(slot+8, 8) == struct.pack('<Q', len(text))
            assert owner.bytes(ix)[pos:pos+len(text)] == t.read(pointer, len(text)) == text
            print(hex(slot), hex(pointer), text.decode())
        sym = handler[2][3][2]
        owner, s = (unit, sym) if unit.referent(sym, 0) else defs[sym.name]
        i, off, _ = owner.referent(s, 0)
        assert owner.bytes(i)[off:off+32] == t.read(0x6483b20, 32)
        assert owner.relocs[i][off+24][0] == 1 and t.rel[0x6483b38] == 0x5c4f180
        if index == 2:
            common = symbol(reader, call, 0)
            (string_obj, string_fn), = funcs[common]
            qualify(string_obj, string_fn, 0x3220210)
        else:
            assert symbol(reader, call, 0) == common
    body, code, rel = fn[1], target.body(MAP), c.rows_for(fn)
    for r in rel:
        r.pop('symbol')
    names = c.demangle([symbol(obj, fn, i) if k != 2 else 'data'
                        for i, (_, k, _, _) in enumerate(fn[2])])
    assert 'grow_one' in names[5] and 'from_unique_rows' in names[6]
    assert 'PerpCoin' in names[6] and 'DecimalString' in names[6]
    for i in (6, 11, 13, 14):
        sym = fn[2][i][2]
        if isinstance(sym['st_shndx'], int):
            helper, = [f for f in obj.funcs if f[3] == sym['st_shndx'] and f[4] == sym['st_value']]
            unit = obj
        else:
            (unit, helper), = funcs[symbol(obj, fn, i)]
        if len(helper[1]) == len(target.body(DEST[i])):
            qualify(unit, helper, DEST[i])
        else:
            print('extent mismatch', hex(DEST[i]), len(helper[1]), len(target.body(DEST[i])))

    def valid(buf):
        return (len(buf) == len(body) and bindings(buf, MAP, rel) == DEST
                and c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(t.read(MAP+1, len(body)))
    for i in range(len(body)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    swapped = bytearray(code)
    for i, j in [(2, 4), (4, 2)]:
        pos = rel[i]['offset']
        struct.pack_into('<i', swapped, pos, DEST[j]-MAP-pos-4)
    assert c.byte_progress.compare(body, swapped, rel)['relocation_qualified'] and not valid(swapped)
    lsda = unwind(t, frame, obj, fn)
    print('LSDA bytes', len(lsda)//2, 'rejected swapped readers and all low-bit flips')
    row = dict(start=MAP, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='L1Map MessagePack (model) ' + c.demangle([fn[0]])[0],
               body_sha256=digest(body), target_body_sha256=digest(code),
               relocations=rel, names=names, destinations=list(map(hex, DEST)), exception_table=lsda,
               **{k: frame[k] for k in ('cie','fde','lsda')}, **metrics)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=metrics['raw_equal_bytes'], windows=[row], unregistered_helpers=helpers)
    return body, json.dumps(doc, indent=2).encode() + b'\n'


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frame, = [f for f in records if f['start'] == MAP]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert (0x327e495, 5, 'call', hex(MAP)) in md.disasm_lite(target.body(0x327e360), 0x327e360)
    ins = list(md.disasm_lite(target.body(MAP), MAP))
    for site, op, dest in [(0x3726053, 'je', 0x37261b7), (0x3726118, 'jne', 0x3726240),
                           (0x3726158, 'jne', 0x372626c), (0x3726220, 'je', 0x3726377)]:
        assert (site, 6, op, hex(dest)) in ins
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    assert first == second
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()
