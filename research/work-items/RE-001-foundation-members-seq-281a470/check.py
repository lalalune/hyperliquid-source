"""RE-001. MultiSigTracker JSON sequence arm."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild

MEMBERS = 0x281a470
CASES = {MEMBERS: ('Key', 'Members')}
FIELDS = {MEMBERS: [
    0x64e6708, 0x1dca800, 0x2447f90, 0x64df4a0,
    0x2da74d0, 0x5f7454, 0x2e322d0, 0x246e3a0,
    0x64df4c0, 0x2775a10, 0x64df4c0, 0x246e3a0,
    0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]}
GOT = {0x64e6708: 0x43bbe90, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · MultiSigTracker JSON sequence visitor', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Static reconstruction of [0x281a470,0x281a7b6), FDE 0x114c508.', 'This closes the 575 vs 838 byte sequence-arm mismatch recorded in', 'RE-001-foundation-state-maps-2d7ac80.', '', '## Observations', '', 'The checker re-reads these calls and descriptor loads from the ELF.', 'The MultiSigTracker parent at 0x1e58fa0 loads user_to_multi_sig_signers', 'and calls 0x2d7ac80 at 0x1e59217 and 0x1e5931b. The dispatcher calls', '0x281a470 at 0x2d7ad71. The sequence reader calls 0x1dca800 at', '0x281a52a. That helper calls 0x1ee08e0 at 0x1dcaab6. The latter', 'loads authorizedUsers, threshold and the two-element MultiSigSigners', 'descriptor. The visitor references duplicate key at 0x5f7454 and', 'calls 0x2da74d0 at 0x281a6db.', '', 'The full compiled function matches 776/838 raw bytes and 774/774', 'outside 16 disjoint four-byte PC32, PLT32 and GOTPCREL fields with', 'addend -4. Every destination is decoded separately. Exchanging the', 'tree drain and tree drop destinations or redirecting collection to', '0x3cb9cd0 survives masking but fails binding. A one-byte shift,', 'extension, truncation and a low-bit flip at every offset all fail.', '', '## Inferences and controls', '', "The independent model adapts the MIT deployer-sets packet's JSON", 'consumers, the state-maps Key model and the locked L1Map library.', 'Keeping both StrRead entry paths and both consuming set directions', 'with six ThinLTO units gets the nested drain inlined. The model uses', 'a 20-byte key and a set of such keys with a machine-word threshold.', 'The struct field names follow the ELF descriptors. No wire format,', 'threshold width or original type identity follows from this alone.', '', '| Array width | Visitor bytes | Visitor qualifies | Set dying_next bytes equal outside fields at 0x2447f90 |', '|---|---|---|---|', '| 19 | 838 | yes | 713/906 |', '| 20 | 838 | yes | 906/906 |', '| 21 | 838 | yes | 713/906 |', '| 25 | 870 | no | 683/906 |', '', 'The nested set drain distinguishes the widths even where the visitor', 'cannot. Its 938 bytes, the 139-byte drop at 0x246e3a0 and 352-byte', 'vector drop at 0x2775a10 qualify after field exclusion. Only the', 'visitor is registered. The element reader is 962 vs 1117, collection', '866 vs 738 and custom error construction 110 vs 123. Next isolate', 'the element reader. Nested bindings, data, vtables and whole-ELF', 'identity remain open. No helper, twin or gate credit.', '', '## Unwind and reproduction', '', 'The initial equal-length unwind check failed. The object FDE has', '88 bytes and the linked FDE 84. offline.log and census.json preserve', 'both. Compare CFI from offset 21 through 83 exactly and require four', 'additional zero DW_CFA_nop bytes in the object. Check the length words', 'separately. Exclude the CIE delta, initial PC and LSDA pointer. The', '32-byte CIE matches outside the personality relocation. Check the', 'personality slot and all 60 LSDA bytes independently. This does not', 'establish complete unwind identity.', '', 'Use two empty directories on Linux x86-64 with rustc 1.95.0 (59807616e,', 'LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and', 'binutils 2.42. Locked offline stream builds can be reused by appending', '--reuse to each build command. The executable crate uses opt-level 3,', 'overflow checks, v0 mangling and six ThinLTO units. No code executes', 'from the target. bodies.bin contains the compiler output. The checker', 'requires the same bytes, digests, fields and control results twice.', '', '```sh', 'p=research/work-items/RE-001-foundation-members-seq-281a470', 'bash "$p/build.sh" work/members20a', 'bash "$p/build.sh" work/members20b', 'python3 -B "$p/check.py" work/members20a work/members20b >work/members20.log', 'cmp "$p/offline.log" work/members20.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', '```', '', 'Initial generation uses --write on check.py and --register on census.py.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['243a7d8f702823ddebbed89773a3cb1f0e28dcb2adada074a1e047fd459fd07e  README.md', '2e44dcba09b249d50cfba097583a4e3f6b437a6713a4cc0c9b1441918460978a  build.sh', '644dde0200f93bd6f75fffd67d7b83ad507ee21c6f0c58d3881e36fd2a011446  main.rs', '73975364189528d195e42c60173e91fd98d4ffbda4dd3f66a874918b9f8f0acf  rows.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8d08b178255a3f5aa734e81b171fc97a4c80194f7b30d8a813d45f0df29f4287  plan.json', '1ad822c74a181e6a71ad93eadc10cf9531d41e6565f354e0bff3184022a93889  bodies.bin', 'e2fc14696b199c3d19e839dd3ba4eca3a6d8fe307e682e8b00270b4e5f4d33e9  census.json', 'db5e6d70d5d19314577aaac215cd5e7b417621999eb28cabf74c60717d6a66d2  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check_data(t, obj, sym, dest):
    i, off, size = obj.referent(sym, 0)
    assert dest == 0x5f7454
    assert obj.bytes(i)[off:off+13] == t.read(dest, 13) == b'duplicate key'
    return 'duplicate key'


def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    assert rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'
    assert rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0
    j = rel[loc + 9][1]['st_shndx']
    assert obj.sections[j].name == '.gcc_except_table.' + fn[0]
    table = obj.bytes(j)
    assert table and t.read(f['lsda'], len(table)) == table
    cfi = {}
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        target_size = 4 + struct.unpack('<I', t.read(va, 4))[0]
        source = raw[offset:offset+size]
        capture = t.read(va, target_size)
        if offset == start:
            # The object FDE ends in four more DW_CFA_nop bytes.
            assert (size, target_size) == (88, 84)
            assert source[target_size:] == bytes(4)
            assert struct.unpack_from('<I', source, 12)[0] == len(fn[1])
            assert source[21:target_size] == capture[21:]
            cfi = dict(object_fde=source.hex(), linked_fde=capture.hex())
            print('FDE', hex(va), source.hex(), capture.hex())
            fields = [*range(4), *fields]
        else:
            assert size == target_size == 32
        assert all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, source[:target_size], strict=True)))
    assert t.rel[0x64efa28] == 0x5cad7b0
    return table.hex(), cfi


def controls(t, target, base):
    results = []
    for width in (19, 21, 25):
        funcs = [f for path in sorted((base/f'control{width}').glob('dmaps.dmaps.*.rcgu.o'))
                 for f in c.Obj(path).funcs]
        visitor, = [f for f in funcs if all(x in f[0] for x in
                    ('4Rows', 'visit_seq', 'serde_json', 'Members'))]
        helper, = [f for f in funcs if all(x in f[0] for x in ('3Key', 'SetValZST', 'dying_next'))]
        assert len(visitor[1]) == (870 if width == 25 else 838)
        if width != 25:
            assert c.byte_progress.compare(visitor[1], target.body(MEMBERS),
                                           c.rows_for(visitor))['relocation_qualified']
        assert len(helper[1]) == 938
        stats = c.byte_progress.compare(helper[1], target.body(0x2447f90), c.rows_for(helper))
        assert not stats['relocation_qualified']
        print('width', width, 'visitor', len(visitor[1]), 'dying_next',
              stats['equal_non_relocation_bytes'], stats['non_relocation_bytes'])
        results.append(dict(width=width, visitor_bytes=len(visitor[1]),
                            visitor_sha256=digest(visitor[1]), helper_sha256=digest(helper[1]),
                            helper_equal=stats['equal_non_relocation_bytes']))
    return results


def compare(t, target, frames, base):
    visitors, functions = {}, {}
    for path in sorted((base/'mfinal').glob('dmaps.dmaps.*.rcgu.o')):
        obj = c.Obj(path)
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(x in fn[0] for x in ('4Rows', 'visit_seq', 'serde_json')):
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
                constants[hex(dest)] = check_data(t, obj, sym, dest)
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
        for va in (0x2447f90, 0x246e3a0, 0x2775a10):
            assert helpers[hex(va)]['qualified']
        names = c.demangle(names)
        assert all(x in names[0] for x in ('grow_one', key, value))
        assert 'SeqAccess' in names[1] and 'next_element_seed' in names[1]
        assert 'dying_next' in names[2] and key in names[2]
        assert names[7] == names[11] and 'Drop' in names[7]
        assert 'from_unique_rows' in names[4] and value in names[4]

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
        for j, wrong in ((2, 0x246e3a0), (7, 0x2447f90), (4, 0x3cb9cd0)):
            pos = rel[j]['offset']
            changed = bytearray(code)
            struct.pack_into('<i', changed, pos, wrong-a-pos-4)
            assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
            assert not valid(changed)
            print('rejected wrong destination', hex(pos), hex(wrong))
        f = frames[a]
        lsda, cfi = unwind(t, f, obj, fn)
        print(hex(a), hex(f['fde']), obj_hash, len(body), metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'], len(rel), len(lsda)//2)
        rows.append(dict(start=a, end=f['end'], component='foundation', dependency=None,
                         offset=len(pool), symbol='L1Map JSON (model) ' + symbol,
                         body_sha256=digest(body), target_body_sha256=digest(code), object_sha256=obj_hash,
                         relocations=rel, names=names, destinations=list(map(hex, FIELDS[a])),
                         constants=constants, helper_checks=helpers, exception_table=lsda, cfi=cfi,
                         **{k: f[k] for k in ('cie','fde','lsda')}, **metrics))
        pool.extend(body)
    doc = dict(target_sha256=c.SHA, key_controls=controls(t, target, base), windows_total=len(rows), bytes_total=len(pool),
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
    assert cies[frames[MEMBERS]['cie']]['personality_slot'] == 0x64efa28
    for a, site, dest in [
        (0x1e58fa0, 0x1e59217, 0x2d7ac80), (0x1e58fa0, 0x1e5931b, 0x2d7ac80),
        (0x2d7ac80, 0x2d7ad71, MEMBERS), (MEMBERS, 0x281a52a, 0x1dca800),
        (0x1dca800, 0x1dcaab6, 0x1ee08e0),
    ]:
        assert (site, 5, 'call', hex(dest)) in md.disasm_lite(target.body(a), a)
        print('call', hex(a), hex(site), hex(dest))
    for a, site, dest, text in [
        (0x1e58fa0, 0x1e5942e, 0x5d3643, b'user_to_multi_sig_signers'),
        (0x1e58fa0, 0x1e59642, 0x6421e78, b'struct MultiSigTracker with 1 element'),
        (0x1ee08e0, 0x1ee0f2e, 0x5d3605, b'authorizedUsers'),
        (0x1ee08e0, 0x1ee134b, 0x5d3614, b'threshold'),
        (0x1ee08e0, 0x1ee0f89, 0x6421e68, b'struct MultiSigSigners with 2 elements'),
    ]:
        assert any(x == site and n == 7 and m == 'lea' and 'rip' in op
                   for x, n, m, op in md.disasm_lite(target.body(a), a))
        assert site + 7 + struct.unpack('<i', t.read(site+3, 4))[0] == dest
        assert t.read(t.rel.get(dest, dest), len(text)) == text
        print('descriptor', hex(site), hex(dest), text.decode())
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
