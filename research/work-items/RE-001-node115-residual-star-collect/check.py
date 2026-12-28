"""RE-001 #3929, static comparison of the star-state row collectors."""
import csv
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
lib = runpy.run_path(str(P.parent/'RE-001-node115-residual-collection-drops/check.py'))
bp, digest, ABI = lib['bp'], lib['digest'], lib['ABI']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VEC, MAP = 0x2eed140, 0x2eed750
MALLOC, FREE, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df498, 0x63f0a50
# Target VA, symbol fragment, expected direct target or GOT slot in instruction order.
CASES = {
    VEC: ('spec_from_iter..SpecFromIter', [0x2f19330, MALLOC, 0x2f19330, 0x2ef3770,
                                         ERROR, FREE, FREE, RESUME, 0x2ee78a0, RESUME]),
    MAP: ('rows..Hybrid', [VEC, 0x2eea080, 0x2f08310, 0x2ee0c00, 0x2eda320,
                          0x64e8b70, 0x2eee300, RESUME, 0x2eee220, RESUME]),
    0x2eea080: ('dedup_by', [0x64df9f8, FREE]*2),
    0x2ef3770: ('do_reserve_and_handle', [ERROR, 0x2ef3680, ERROR]),
    0x2ee78a0: ('drop_in_place$LT$alloc..vec..Vec', [FREE, FREE]),
    0x2eee220: ('drop_in_place$LT$alloc..vec..Vec', [FREE, FREE]),
    0x2eee300: ('drop_in_place$LT$alloc..collections..vec_deque..VecDeque', [FREE]*3),
    0x2ee0c00: ('9shrink_to', [0x64df508, 0x64df508, 0x64df568, 0x64df588,
                             ERROR, FREE, 0x2edea90, RESUME]),
    0x2eda320: ('insertion_sort_shift_left', [0x64dfb50]*2),
    0x455ada0: ('binary_search_by', [0x64dfb50]*5),
    0x35bea90: ('search_tree', [0x64dfb50]),
}
EXTRA = {0x2f19330: '8call_mut', 0x2f08310: 'BTreeMap', 0x2ef3680: 'finish_grow',
         0x2edea90: 'Guard', RESUME: '_Unwind_Resume'}
RELATIVE = {MALLOC: ('_rjem_je_malloc', 0x6355830), ERROR: ('handle_error', 0x141e264),
            FREE: ('_rjem_je_sdallocx', 0x635de30), 0x64df588: ('_rjem_je_realloc', 0x635a7a0),
            0x64e8b70: ('driftsort_main', 0x2eee620)}
IMPORTS = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64df9f8: 'bcmp', 0x64dfb50: 'memcmp'}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — collecting the userStarState rows', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree 43381b3b55737cde2159fc460db5d531d1e59b61. Static analysis only.', 'This packet measures the two collectors between the query and its row mapper.', 'Both are empty-attribution rows in RE-001-node115-fde-residual-ledger-s3.', 'The query name follows RE-001-i11361-w11n41-star-row. That packet compared', 'the mapper at 0x2f19330 and left both collectors open.', '', '## Reproduce', '', 'From the repository root on Linux with Python 3.12.3, pyelftools 0.33,', 'Capstone 5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2) and binutils, run', '', '```sh', 'p=research/work-items/RE-001-node115-residual-star-collect', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 "$p/check.py"', 'objdump -d -Mintel --start-address=0x2eed140 --stop-address=0x2eed37b artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2eed750 --stop-address=0x2eed886 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2eea080 --stop-address=0x2eea236 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2f19330 --stop-address=0x2f19518 artifacts/node/115/hl-node', '```', '', 'The check compiles independently authored MIT Rust and reads relocatable', 'objects only. It uses the existing MIT jem_abi probe from', 'RE-002-i3929-sysroot-btree-fromiter-census. There is no Cargo dependency graph.', 'The exact rustc commands are in build() in check.py. Edition 2021, opt-level 3,', 'overflow checks enabled, rows rlib with embedded bitcode and the collector', 'with ThinLTO, 16 codegen units. All build output is temporary under work/.', 'Two clean builds must agree on the measured code, relocations, controls and', 'exception records. For initial registration the additional command was', '`python3 "$p/check.py" --register` followed by staging the packet and', '`make catalogue`. Ordinary replay leaves tracked files unchanged.', '', '## Observations', '', 'Coordinates are ELF VAs with exclusive ends. File offsets in .text equal', 'VA minus 0x1000. The check verifies the ELF digest, section mapping,', 'decoded FDEs, complete object symbols and incoming E8 calls. comparison.json', 'retains caller records, target instruction bytes for the incoming edges,', 'hashes, raw difference offsets, object symbols, operand fields and destinations.', 'bodies.bin contains the two unmodified object bodies in table order.', '', '| #115 extent | FDE bytes | raw equal | relocation fields | equal outside fields |', '| --- | ---: | ---: | ---: | ---: |', '| 0x2eed140..0x2eed37b | 571 | 535 | 10 x 4 | 531/531 |', '| 0x2eed750..0x2eed886 | 310 | 275 | 10 x 4 | 270/270 |', '', 'Both calls at 0x2a53d5e and 0x2a53ec3 in 0x2a53be0 reach 0x2eed750.', 'Its call at 0x2eed773 reaches 0x2eed140. The inner loop advances by', '0x510, calls 0x2f19330 at 0x2eed19e and 0x2eed25b, and skips rows whose', 'first word is 0x8000000000000000. The first retained item allocates', '0x80 bytes for four 32-byte rows. Growth at 0x2eed298 requests one more', 'with alignment 8 and stride 32. The empty path writes (0,8,0).', '', 'The outer body tests lengths 2 and 21 for sorting, calls 0x2eea080, then', 'compares the new length against 64. The larger path transfers a stride-32', 'iterator into 0x2f08310 and writes the high-bit marker. The smaller path', 'sets head to zero and calls 0x2ee0c00 with second argument zero. At', '0x2eea0ec the adjacent string lengths are compared. After bcmp at', '0x2eea107 reports equality, the exchanges at 0x2eea111..0x2eea13d', 'include the final eight-byte field and the superseded allocation is freed.', '', '## Interpretation and comparison', '', "The outer body fits foundation's hybrid L1Map FromIterator implementation.", 'The 64-row cutoff and deque shrink agree with the native representation', 'modeled in src/node115-base/src/l1_map.rs. Stable key sorting and swapping', 'duplicates before removal retain the last value. The 438-byte dedup_by', 'helper independently qualifies with that swap. Without a swap the initial', 'probe produced a 278-byte helper. The inner collector is rust-alloc', 'Vec SpecFromIter. The registration allocates it to foundation as a dependency.', 'No info-api implementation credit is added.', '', 'A separate rlib also instantiates the generic string-key sort. Omitting that', 'instantiation makes the call to driftsort_main direct and shortens the outer', 'function to 309 bytes. Keeping the FromIterator pointer observable prevents', 'elision of the return pointer. These choices describe a probe build. The', 'original crate graph, flags, field names and value types are unknown.', 'Record and State are layout stand-ins. The bool and byte do not establish', 'the meaning or valid range of the two-byte field.', '', 'The only masked bytes are four-byte object R_X86_64_PLT32 or', 'R_X86_64_GOTPCREL relocations with addend -4. The verifier independently', 'decodes every target displacement and checks the specified destination.', 'It checks relative slots, imported symbol names and the _Unwind_Resume', 'PLT binding. Each one-bit mutation of a relocation field, selected other', 'bytes and a one-byte truncation must fail. No linked placement is inferred.', 'Of 881 bytes, 810 agree raw and 801/801 agree outside the fields.', 'Zero whole raw matches, two relocation-qualified matches.', '', 'The helper controls in comparison.json qualify at 0x2eea080 (dedup),', '0x2ef3770 (reserve), 0x2ee78a0 and 0x2eee220 (Vec cleanup), 0x2eee300', '(deque cleanup), 0x2ee0c00 (shrink), 0x2eda320 (insertion sort),', '0x455ada0 (deque search) and 0x35bea90 (tree search). They receive no', 'additional registration or byte credit. A named comparison function', 'initially produced a 297-byte insertion sort, even though the same build', 'contained a different 300-byte specialization. Its caller LSDA differed', 'at offsets 23 and 25 (e8/1f versus fc/0b). Using a shared generic sort', 'with an inline key comparison reproduces the 300-byte helper actually', 'referenced by the outer object and removes both LSDA differences.', '', 'Both exception tables agree in full (32 and 36 bytes). CFI agrees after', 'excluding linked CIE, PC and LSDA pointer fields and accounting for four', "additional trailing DW_CFA_nop bytes in the inner target FDE. The caller's", 'CFI needs no padding adjustment. Raw records are in comparison.json.', '', '## Remaining gaps', '', 'The mapper at 0x2f19330 is 488 bytes versus 617 in this build. The', 'BTreeMap constructor at 0x2f08310 is 358 versus 357. They remain mismatches', 'even though the call destinations agree with the expected roles. The sort', 'GOT slot 0x64e8b70 resolves to 0x2eee620. Its implementation, transitive', 'helpers, allocator, external library behavior, original data and vtables,', 'personality and CIE identity, linked relocations, complete unwind graph and', 'whole ELF are outside this claim. No gate or component denominator changes.', 'Next test the mapper with the tree search kept out of line and check its', 'single-byte sentinel store separately from the two-byte success store.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['142ce6671a5f76374c5c4840eb38e48ab0cab2330c5421a0c45292856f473520  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '4e6b53e92da7e6f3d6edb3077a96803ad92af86fd588bb29556b3dcc54f0631a  collect.rs', 'e55bd1e5941f5137d6df1f2b62c6d3aae0227160889eee5a56c54dea273206a3  rows.rs', '4f7f2b13ea84c3684393dd7f055c59aa77c11725980471a63f0665c11c8b67d1  comparison.json', 'dfb2a2fca4ca6af1bdb8b1c86a6cad3bfaec5d4b892aa4ebc51f4ee47427682e  bodies.bin']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def build(out, shared=True):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-type=rlib', ABI], check=True)
    flags += ['-Ccodegen-units=16']
    if shared:
        flags += ['--cfg', 'shared']
    subprocess.run(flags + ['--crate-type=rlib', '-Cembed-bitcode=yes', P/'rows.rs'], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                             '--extern', f'rows={out}/librows.rlib',
                             '-Clto=thin', '--emit=obj', P/'collect.rs'], check=True)
    for path in sorted(out.glob('collect.collect.*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield elf, sym


def extract(elf, sym):
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    body = sec.data()
    rel = elf.get_section_by_name('.rela'+sec.name)
    refs = []
    for r in rel.iter_relocations():
        dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        name = dest.name or elf.get_section(dest['st_shndx']).name
        pos = r['r_offset']
        assert body[pos:pos+4] == bytes(4)
        refs.append(dict(offset=pos, type=r['r_info_type'], addend=r['r_addend'], symbol=name))
    return body, refs


def compare(data, target_elf, frames, funcs, va):
    fragment, calls = CASES[va]
    f = frames[va]
    target = data[va-4096:f['end']-4096]
    options = [(e, s) for e, s in funcs if fragment in s.name and s['st_size'] == len(target)]
    # Vec drop is local in several CGUs. Require identical instructions and operands.
    if va in (0x2eda320, 0x2eee220, 0x2ee78a0):
        caller = VEC if va == 0x2ee78a0 else MAP
        e, s = next((e, s) for e, s in funcs if CASES[caller][0] in s.name and '9from_iter' in s.name and s['st_size'] == frames[caller]['end'] - caller)
        called = extract(e, s)[1][CASES[caller][1].index(va)]['symbol'].removeprefix('.text.')
        options = [(e, s) for e, s in options if s.name == called]
    elf, sym = options[0]
    body, refs = extract(elf, sym)
    for e, s in options[1:]:
        assert extract(e, s) == (body, refs)
    if va in (MAP, VEC):
        assert len(options) == 1 and '9from_iter' in sym.name
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = list(md.disasm(target, va))
    assert ins[-1].address + ins[-1].size == f['end']
    for ref, addr in zip(refs, calls, strict=True):
        kind = 9 if addr in RELATIVE or addr in IMPORTS else 4
        name = (RELATIVE[addr][0] if addr in RELATIVE else IMPORTS[addr] if addr in IMPORTS
                else CASES[addr][0] if addr in CASES else EXTRA[addr])
        assert name in ref['symbol'], (va, ref, name)
        assert (ref['type'], ref['addend']) == (kind, -4)
        pos = ref['offset']
        i, = [i for i in ins if i.address + i.size == va + pos + 4]
        if va in (MAP, VEC):
            assert i.mnemonic == 'call' and i.bytes[:-4] == (b'\xe8' if kind == 4 else b'\xff\x15')
        ref['expected'] = addr
    qualified = lib['qualified']
    assert qualified(va, body, target, refs), hex(va)
    assert not qualified(va, body, target[:-1], refs)
    for pos in [0, len(body)//2, len(body)-1] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        assert not qualified(va, body, bad, refs)
    rec = dict(start=va, end=f['end'], fde=f, symbol=sym.name, copies=len(options),
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    if va in (MAP, VEC):
        assert len([i for i in ins if i.mnemonic == 'call']) == len(refs)
        u = lib['object_unwind'](elf, sym)
        obj = bytes.fromhex(u['fde_hex'])
        raw = lib['frame_record'](data, f['fde'])
        assert obj[12:17] == raw[12:17]
        if va == MAP:
            assert obj[21:] == raw[21:]
        else:
            assert obj[21:]+bytes(4) == raw[21:]
        lsda = bytes.fromhex(u['lsda_hex'])
        offset, = target_elf.address_offsets(f['lsda'], len(lsda))
        native = data[offset:offset+len(lsda)]
        diff = [i for i, (a, b) in enumerate(zip(lsda, native)) if a != b]
        assert not diff, diff
        rec['unwind'] = dict(**u, target_fde_hex=raw.hex(), target_lsda_hex=native.hex(),
                             lsda_difference_offsets=diff)
    return rec, body


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    target = ELFFile(io.BytesIO(data))
    text = target.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    frames = {f['start']: f for f in lib['eh_frame_records'](data)[1]}
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as stream:
        rows = csv.reader(stream, delimiter='\t')
        next(rows)
        unowned = {int(s, 16): int(e, 16) for s, e, _, _, _, a in rows if not a}
    assert unowned[VEC] == frames[VEC]['end'] == 0x2eed37b
    assert unowned[MAP] == frames[MAP]['end'] == 0x2eed886
    dynamic = target.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dynamic.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    lib['check_unwind_slots'](target, data, relative)
    for slot, (_, dest) in RELATIVE.items():
        assert relative[slot] == dest
    for slot, name in IMPORTS.items():
        r = slots[slot]
        assert (r['r_info_type'], r['r_addend']) == (6, 0)
        assert target.get_section(dynamic['sh_link']).get_symbol(r['r_info_sym']).name == name
    incoming = []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for caller, site, dest in [(0x2a53be0, 0x2a53d5e, MAP), (0x2a53be0, 0x2a53ec3, MAP),
                               (MAP, 0x2eed773, VEC), (VEC, 0x2eed19e, 0x2f19330),
                               (VEC, 0x2eed25b, 0x2f19330), (0x2f19330, 0x2f19444, 0x35bea90),
                               (0x2f19330, 0x2f19472, 0x455ada0)]:
        code = data[caller-4096:frames[caller]['end']-4096]
        i, = [i for i in md.disasm(code, caller) if i.address == site]
        assert (i.mnemonic, i.op_str) == ('call', hex(dest))
        incoming.append(dict(site=hex(site), caller=frames[caller], call_hex=i.bytes.hex(), dest=hex(dest)))
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        def run(name):
            funcs = list(build(Path(tmp)/name))
            results = {va: compare(data, target, frames, funcs, va) for va in CASES}
            gaps = []
            for va, fragment in [(0x2f19330, '8call_mut'), (0x2f08310, 'BTreeMap')]:
                sym, = [s for _, s in funcs if fragment in s.name and
                        (va == 0x2f19330 or 'FromIterator' in s.name)]
                assert sym['st_size'] != frames[va]['end']-va
                gaps.append(dict(target=frames[va], symbol=sym.name, object_length=sym['st_size']))
            return results, gaps
        results, gaps = run('first')
        assert (results, gaps) == run('repeat')
        e, s = next((e, s) for e, s in build(Path(tmp)/'single', False)
                    if 'rows..Hybrid' in s.name and '9from_iter' in s.name)
        neg, rel = extract(e, s)
        assert len(neg) == 309 and rel[5]['type'] == 4 and 'driftsort_main' in rel[5]['symbol']
    vec, body = results.pop(VEC)
    outer, more = results.pop(MAP)
    assert outer['relocations'][0]['symbol'] == vec['symbol']
    assert outer['relocations'][2]['symbol'] == gaps[1]['symbol']
    for ref in outer['relocations'] + vec['relocations']:
        addr = ref['expected']
        if addr in results:
            assert ref['symbol'].removeprefix('.text.') == results[addr][0]['symbol'], (ref['symbol'], results[addr][0]['symbol'])
    assert vec['relocations'][0]['symbol'] == vec['relocations'][2]['symbol'] == gaps[0]['symbol']
    vec.update(source_offset=0, label='alloc Vec SpecFromIter, star-state rows', dependency='rust-alloc')
    outer.update(source_offset=len(body), label='foundation L1Map FromIterator, star-state rows')
    return dict(target_sha256=SHA, sources={str(p): digest(p.read_bytes()) for p in
                (ABI, P/'rows.rs', P/'collect.rs')}, incoming=incoming, relative=RELATIVE, imports=IMPORTS,
                records=[vec, outer], helper_controls=[r for r, _ in results.values()], gaps=gaps,
                without_shared_sort=dict(length=len(neg), sha256=digest(neg), sort=rel[5]),
                totals=bp.summarize([vec['comparison'], outer['comparison']])), body+more


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        evidence = str(P/'comparison.json')
        existing = bp.load_registry(Path.cwd())['windows']
        groups = {}
        for index, r in enumerate(doc['records']):
            start, end = r['start'], r['end']
            w = dict(id=f'node115-residual-star-collect-{start:x}', label=f"{r['label']} ({start:#x})",
                     component='foundation', target='node115', start=start, end=end,
                     target_body_sha256=r['target_body_sha256'],
                     source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                                 body_sha256=r['source_body_sha256']),
                     source_kind='Independent Rust 1.95.0 ThinLTO with layout stand-ins',
                     boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                     evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
            if 'dependency' in r:
                w['dependency'] = r['dependency']
            for other in existing:
                if other['target'] == 'node115' and start < other['end'] and end > other['start']:
                    assert other['id'] == w['id'], other['id']
            shard = 'dep-rust-alloc-02' if start == VEC else 'fp-foundation'
            groups[shard] = w
        for path, data in files.items():
            path.write_bytes(data)
        for shard, w in groups.items():
            lib['upsert_windows']([w], shard=f'research/byte-windows/{shard}.json',
                                  evidence={str(p): digest(b) for p, b in files.items()})
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
    print(doc['totals'])
