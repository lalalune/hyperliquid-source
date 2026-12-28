"""Static verification for the serde_core Vec visitor at node #115 VA 0x38b0f10."""
import argparse
import csv
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
LIB = runpy.run_path(str(P.parent/'RE-001-node115-residual-collection-drops/check.py'))
BP, digest = LIB['bp'], LIB['digest']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END = 0x38b0f10, 0x38b113d
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
BASE = P.parent/'RE-001-node115-residual-perp-visitor'
objects = runpy.run_path(str(BASE/'check.py'))['objects']
GOT = {0x64e60c8: 0x43bc6e0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d90a50)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
REFS = [('memcpy', 0x64df508), ('has_next_element', 0x3f4cb30),
        ('anon.', 0x7c89bb), ('anon.', 0x6483dc8), ('deserialize_struct', 0x4042ae0),
        ('grow_one', 0x64e60c8), DROP, FREE, ('drop_in_place', 0x38f9d40), CLEANUP,
        DROP, FREE, RESUME, CLEANUP, ('drop_in_place', 0x38fd4e0), RESUME, CLEANUP]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — PerpDex array reader at 0x38b0f10', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 6c7e8e3fb0. The snapshot-3 residual row has empty attribution.', 'One complete FDE qualifies for dependency vendored-crates under foundation.', 'No first-party or acceptance gate change.', '', '## Reproduce', '', 'From the checkout root with rustc 1.95.0, Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33 and the locked dependencies in the offline Cargo cache:', '', '```sh', 'p=research/work-items/RE-001-node115-residual-perp-json', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'root=$(mktemp -d work/perp-json.XXXXXXXX)', 'bash "$p/build.sh" "$root"', 'python3 "$p/check.py" "$root"', 'objdump -d -Mintel --start-address=0x3fc7310 --stop-address=0x3fc75d6 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x38b0f10 --stop-address=0x38b113d artifacts/node/115/hl-node', '```', '', 'The script uses the MIT RE-008-alt-state-type-decoders state harness and', "its locked profile. Only a temporary copy's exercise function changes,", 'instantiating serde_json::from_str for Vec of trackers::PerpDex. Cargo', 'builds the library offline with four jobs. Two ThinLTO builds use the', 'residual-perp-visitor probe, the same library and jem_abi, 16 codegen', 'units, checked overflow and opt-level 3. The checker reads saved objects.', 'Neither the probe nor the node runs. Add --register to the checker only', 'when regenerating the raw body, comparison and vendored-crates-06 entry.', '', '## Observations', '', 'The call at ELF VA 0x3fc73d2 (e8 39 9b 8e ff) in 0x3fc7310..0x3fc75d6', 'reaches 0x38b0f10..0x38b113d (file offset 0x38aff10). The loop checks', '0x3f4cb30, already compared as serde_json SeqAccess has_next_element.', 'The two LEAs at 0x38b0fc3 and 0x38b0fca supply the seven bytes PerpDex', 'at 0x7c89bb and the four-entry table at 0x6483dc8 to 0x4042ae0. Following', "the R_X86_64_RELATIVE slots and the independent object's R_X86_64_64", 'records yields the same bytes and lengths for books, funding_tracker,', 'twap_tracker and perp_to_annotation in order. The decoder result is', 'checked against 0x8000000000000000. The success path copies 496 bytes', 'plus two words, grows via 0x64e60c8 when full and appends 512 bytes via', 'memcpy at 0x38b0f84. Both indirect copies use r15 from 0x64df508.', '', '## Comparison and limits', '', 'The compiled symbol identifies serde_core 1.0.229 VecVisitor::visit_seq', 'specialized for serde_json SeqAccess over StrRead. The name table and', 'stride strongly support the PerpDex layout used here. The table alone', 'cannot establish nested types, defaults or all error behavior.', '', 'The two post-LTO objects agree on the complete 557-byte STT_FUNC and', 'comparison record. 495 bytes agree raw. All 489 bytes outside 17 four-byte', 'PC-relative relocation fields agree. Each operand must resolve to the', 'recorded address or slot. The checker rejects a truncated extent and each', 'single low-bit flip across all 557 positions, including the displacements.', 'comparison.json contains the symbols, offsets, addends, raw hashes, slot', 'targets, field table and unwind records. The CFI including padding agrees', 'after separating the CIE, code and LSDA references. The 68-byte exception', 'table agrees at 0x2cf86c.', '', 'The adjacent controls use the actual referenced symbol names, including', 'ThinLTO suffixes. None matches raw. Source and target lengths in bytes:', '', '| Edge | Source | Target |', '| --- | ---: | ---: |', '| sequence caller 0x3fc7310 | 646 | 710 |', '| struct decoder 0x4042ae0 | 8583 | 8695 |', '| element drop 0x3d90a50 | 381 | 381 |', '| cleanup drop 0x38f9d40 | 381 | 269 |', '| vector drop 0x38fd4e0 | 191 | 191 |', '', 'No adjacent bytes are registered here. Equal lengths alone leave the two', 'drop comparisons open in this build. The cleanup clone has a different', 'extent even though both compiled names reference PerpDex. Imported', 'memcpy, allocator, panic and unwinder implementations, whole-program', 'relocation and unwind placement, and any external vtable references remain', "outside the comparison. Next compare the struct decoder's field readers", 'and cleanup inlining to locate its 112-byte size difference.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['9faf4227b9ffe7eb1ef2c9f60234fa83c6efe350f1f27342139fe3b6490b1d68  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8334bee5edda61d3b572c50afde976b65521f059d6ba5e0d63dc89446154ba2f  build.sh', 'a2a1c7b556577957b842de752e93c99a8ebc1ed6ea0cb702cea929aeabb6af51  bodies.bin', 'e153aa6eb1d734b54b736bea32c6f0fd5a229766dadf1cc9e58bd48324713440  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def literals(folder, refs, data, elf, relative):
    def section(name):
        (e, s), = [(e, s) for e, s in objects(folder) if s.name == name]
        sec = e.get_section(s['st_shndx'])
        assert s['st_value'] == 0 and sec.data_size == s['st_size']
        return e, sec

    _, name = section(refs[2]['symbol'])
    pos, = elf.address_offsets(refs[2]['expected'], 7)
    assert data[pos:pos+7] == name.data() == b'PerpDex'
    e, fields = section(refs[3]['symbol'])
    base = refs[3]['expected']
    pos, = elf.address_offsets(base, 64)
    assert data[pos:pos+64] == fields.data()
    rel = e.get_section_by_name('.rela'+fields.name)
    names = ['books', 'funding_tracker', 'twap_tracker', 'perp_to_annotation']
    rows = []
    for i, (r, field) in enumerate(zip(rel.iter_relocations(), names, strict=True)):
        assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (16*i, 1, 0)
        f = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        slot = base+16*i
        va = relative[slot]
        assert struct.unpack_from('<QQ', fields.data(), 16*i) == (0, len(field))
        pos, = elf.address_offsets(va, len(field))
        assert field.encode() == e.get_section(f['st_shndx']).data() == data[pos:pos+len(field)]
        rows.append(dict(slot=slot, address=va, field=field))
    return dict(name='PerpDex', fields=rows, table_hex=fields.data().hex())


def measure(folder, data, elf, frame, relative):
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'PerpDex', 'visit_seq'))]
    (e, s), = [(e, s) for e, s in visitors if 'serde_json' in s.name and 'StrRead' in s.name]
    assert 'SeqAccess' in s.name and s['st_info']['type'] == 'STT_FUNC'
    sec = e.get_section(s['st_shndx'])
    body = sec.data()
    assert s['st_value'] == 0 and s['st_size'] == len(body) == END-VA
    rel = e.get_section_by_name('.rela'+sec.name)
    target = data[VA-4096:END-4096]
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(target, VA))
    assert ins[-1].address + ins[-1].size == END
    refs = []
    for r, (tag, addr) in zip(rel.iter_relocations(), REFS, strict=True):
        dest = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        kind = 9 if addr in GOT or addr == 0x64df508 else 2 if tag == 'anon.' else 4
        assert tag in dest.name and (r['r_info_type'], r['r_addend']) == (kind, -4)
        if tag in ('deserialize_struct', 'grow_one', 'drop_in_place'):
            assert 'PerpDex' in dest.name
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == VA+offset+4]
        assert i.mnemonic == ('mov' if tag == 'memcpy' else 'lea' if kind == 2 else 'call')
        assert body[offset:offset+4] == bytes(4)
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    assert refs[6]['symbol'] == refs[10]['symbol']
    assert [i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r15'] == [
        0x38b0f84, 0x38b1001]
    strings = literals(folder, refs, data, elf, relative)
    good = LIB['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    for pos in range(len(target)):
        bad = bytearray(target)
        bad[pos] ^= 1
        assert not good(VA, body, bad, refs)
    u = LIB['object_unwind'](e, s)
    unwind = LIB['check_unwind'](data, elf, frame, u)
    return dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), symbol=s.name, fde=frame, unwind=unwind,
                strings=strings, relocations=refs, comparison=BP.compare(body, target, refs)), body


def neighbors(folder, data, frames, refs):
    # Compare exact symbol identities at the call edges, including ThinLTO clones.
    syms = {s.name: (e, s) for e, s in objects(folder) if 'PerpDex' in s.name}
    caller, = [name for name in syms if 'deserialize_seq' in name and 'VecVisitor' in name]
    edges = [(0x3fc7310, caller)] + [(refs[i]['expected'], refs[i]['symbol'])
                                     for i in (4, 6, 8, 14)]
    results = []
    for va, name in edges:
        e, s = syms[name]
        body = e.get_section(s['st_shndx']).data()
        assert s['st_value'] == 0 and s['st_size'] == len(body)
        frame = frames[va]
        target = data[va-4096:frame['end']-4096]
        results.append(dict(start=va, end=frame['end'], symbol=name,
                            source_length=len(body), source_sha256=digest(body),
                            target_length=len(target), target_sha256=digest(target),
                            raw_equal=body == target))
    return results


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        row, = [r for r in csv.reader(f, delimiter='\t') if r[0] == hex(VA)]
        assert row[1] == hex(END) and row[-1] == ''
    frames = {x['start']: x for x in LIB['eh_frame_records'](data)[1]}
    frame = frames[VA]
    assert frame['end'] == END and frame['lsda'] == 0x2cf86c
    caller = frames[0x3fc7310]
    code = data[caller['start']-4096:caller['end']-4096]
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == 0x3fc73d2]
    assert (call.mnemonic, call.op_str) == ('call', hex(VA))
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dyn.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    for slot, va in GOT.items():
        assert relative[slot] == va
    memcpy = slots[0x64df508]
    assert (memcpy['r_info_type'], memcpy['r_addend']) == (6, 0)
    assert elf.get_section(dyn['sh_link']).get_symbol(memcpy['r_info_sym']).name == 'memcpy'
    rec, blob = measure(root/'first', data, elf, frame, relative)
    assert (rec, blob) == measure(root/'repeat', data, elf, frame, relative)
    adjacent = neighbors(root/'first', data, frames, rec['relocations'])
    assert adjacent == neighbors(root/'repeat', data, frames, rec['relocations'])
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], BASE/'probe.rs', BASE/'check.py', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/trackers.rs')}
    return dict(target_sha256=SHA, sources=hashes, caller=caller, call_hex=call.bytes.hex(),
                site=hex(call.address), slots=GOT,
                adjacent_controls=adjacent, records=[rec]), blob


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    doc, blob = check(args.root)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    rec, = doc['records']
    if args.register:
        key = 'node115-residual-perp-json-38b0f10'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < END and w['end'] > VA:
                assert w['id'] == key
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label='serde_core VecVisitor::visit_seq for JSON PerpDex, 512-byte layout (0x38b0f10)',
                      component='foundation', dependency='vendored-crates', target='node115', start=VA, end=END,
                      target_body_sha256=rec['target_body_sha256'],
                      source=dict(path=src, offset=0, encoding='binary', body_sha256=digest(blob)),
                      source_kind='rustc 1.95.0 ThinLTO, vendored serde_core 1.0.229, layout stand-in',
                      boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                      evidence=ev, relocations=dict(path=ev, pointer=['records', 0, 'relocations']))
        LIB['upsert_windows']([window], shard='research/byte-windows/dep-vendored-crates-06.json',
                              evidence={p: digest(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            assert Path(p).read_bytes() == b
    print(BP.summarize([rec['comparison']]))
