"""Recheck the two #115 serde Content vector walks against independent links."""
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
CASES = [
    (0x389ccd0, 0x389cf1c, 0x2ce230, 0x3968dc0, 0x3968e12, 0x3a9c2d0, 'rmp_serde', 0),
    (0x38a9790, 0x38a99b7, 0x2ceff8, 0x396cda0, 0x396cdf2, 0x3a9d1f0, 'serde_json', 4),
]
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e60f8: 0x43bbcd0,
         0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab,
         0x6473fb8: 0x443ca6}
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
DE = Path('src/node-runtime/vendor/serde-1.0.229/src/private/de.rs')


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | Two buffered Unvalidated sequences', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 44136e308d. Two empty-attribution S3 ledger FDEs belong to', 'serde_core 1.0.229 VecVisitor with serde 1.0.229 private SeqDeserializer.', 'Dependency vendored-crates, research allocation foundation.', '', '## Reproduce', '', 'Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7', 'and pyelftools 0.33. From the checkout root run', '', '```sh', 'p=research/work-items/RE-001-node115-residual-content-visitors', 'd=research/work-items/RE-001-node115-residual-delayed-visitor', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'a=$(mktemp -d work/content-a.XXXXXXXX)', 'b=$(mktemp -d work/content-b.XXXXXXXX)', 'for root in "$a" "$b"; do', '    bash "$d/build.sh" "$root"', '    bash "$p/build.sh" "$root" "$root/content"', 'done', 'python3 "$p/check.py" "$a/content" "$b/content"', 'objdump -d -Mintel --start-address=0x389ccd0 --stop-address=0x389cf1c artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x38a9790 --stop-address=0x38a99b7 artifacts/node/115/hl-node', '```', '', 'The first build script provides the RE-008-alt-state-type-decoders', 'state library with its existing Unvalidated definition, locked offline', 'dependencies and jem_abi allocator. The second compiles probe.rs using', 'those rlibs with ThinLTO, opt-level 3, checked overflow and 16 codegen', 'units. No captured or probe executable runs. Use --register on check.py', 'to write the comparison and update dep-vendored-crates-06.json.', '', '## Observations and interpretation', '', 'The coordinates below are ELF VAs with exclusive ends. File offsets for', 'these functions are VA minus 0x1000. Both callers are registered serde', 'ContentDeserializer paths. Each loop consumes 32-byte Content elements,', 'tests tag 0x16, bounds capacity by 0x20000 (1 MiB divided by 8), and', 'stores eight-byte elements. Each passes the same eleven bytes at', '0x7db279, `Unvalidated`, to a newtype reader. The count overflow', 'Location at 0x6473fb8 resolves to the path ending in serde/src/private/de.rs', 'at 0x443ca6, line 1575 column 21. Both builds point to the count increment', 'at those coordinates under a different build prefix. The growth slot', '0x64e60f8 resolves to 0x43bbcd0. Both unwinds call 0x3b62630 to drop', 'Content. The rebuilt symbols identify different error types.', '', '| Caller and call site | Visitor FDE | Newtype reader | Error type | Raw | Outside relocations |', '| --- | --- | --- | --- | --- | --- |', '| 0x3968dc0 at 0x3968e12 | 0x389ccd0..0x389cf1c | 0x3a9c2d0 | rmp_serde | 542/588 | 540/540 |', '| 0x396cda0 at 0x396cdf2 | 0x38a9790..0x38a99b7 | 0x3a9d1f0 | serde_json | 505/551 | 503/503 |', '', 'The first checks the returned byte against 9 at 0x389ce08. The second', 'checks RAX against -1 and 1 at 0x38a98b8 and 0x38a98c1. The probe uses', 'u64 for the inner type. The wrapper name and stride are observed.', 'Its precise semantic type is unresolved.', '', '## Results and limitations', '', 'bodies.bin concatenates both complete compiler symbols. comparison.json', 'stores their offsets, hashes, raw mismatches, object symbols, callers,', 'FDE and exception bytes. Two builds agree. The checker masks only twelve', 'four-byte PC32, GOTPCREL or PLT32 fields per body with addend -4, checks', 'every displacement and referenced slot, and rejects truncation and', 'a one-bit change at each byte independently. All 40 LSDA bytes match', 'per function at 0x2ce230 and 0x2ceff8. CFI agrees after excluding', 'linked references, record length and four trailing DW_CFA_nop bytes', 'present only in the JSON object. There are two relocation-qualified', 'bodies and zero raw-equal bodies. No gate change.', '', 'For a failed control, replace the import of Unvalidated in a temporary', 'probe with `#[derive(Deserialize)] pub struct Unvalidated<T>(pub T);`', 'and compile with the same script using that file. This emitted 587 and', '550 bytes with direct PLT32 grow_one calls. Both miss the corresponding', 'FDE size by one byte. No credit for that pair. The caller contexts,', 'inner reader behavior, allocator, transitive drops, personality, remaining', 'data and whole executable are outside this comparison. Next distinguish', "possible eight-byte payloads using the newtype readers' visitors."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1eccd9cb28f9296015212b9daec548b41b102ca3c9118264c132cd4b315e3936  README.md', '2072b352d612fd57383c26400bfa4fa7f23c4e81727d55192f079facb15ec936  probe.rs', '3903cc24893700eba5871e6f598e84f6e5a0f00cbc0aad381ff2051f09877baa  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'f12df667562132ba2ff5a4c7bf7032096f4c79fc1f768aa19a8873a8b1396d1b  bodies.bin', '6f9a9c707a6f3e55014beaa5bda80a0c16626fe414b2f037a030074e9c473703  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def instructions(data, frame):
    start, end = frame['start'], frame['end']
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = list(md.disasm(data[start-4096:end-4096], start))
    assert code[-1].address + code[-1].size == end
    return code


def measure(folder, data, elf, frames):
    symbols = {}
    for path in sorted(folder.glob('content_bin.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size']:
                symbols[sym.name] = (obj, sym)

    def section(name):
        obj, sym = symbols[name]
        sec = obj.get_section(sym['st_shndx'])
        assert sym['st_value'] == 0 and sec.data_size == sym['st_size']
        return obj, sec

    rows, blob = [], b''
    for va, end, lsda, parent, site, inner, error, padding in CASES:
        f = frames[va]
        assert (f['end'], f['lsda']) == (end, lsda)
        call, = [i for i in instructions(data, frames[parent]) if i.address == site]
        assert (call.mnemonic, call.op_str) == ('call', hex(va))
        ins = instructions(data, f)
        name, = [n for n in symbols if all(k in n for k in
                 ('serde_core', 'VecVisitor', 'Unvalidatedy', 'visit_seq', 'SeqDeserializer', error))]
        obj, sec = section(name)
        body, target = sec.data(), data[va-4096:end-4096]
        assert len(body) == end-va
        expected = [('_rjem_je_malloc', 0x64df480), ('anon.', 0x7db279),
                    ('deserialize_newtype_struct', inner), ('grow_one', 0x64e60f8),
                    ('_rjem_je_sdallocx', 0x64df4a0), ('anon.', 0x6473fb8),
                    ('panic_const_add_overflow', 0x64df520), ('handle_error', 0x64df498),
                    ('drop_in_place', 0x3b62630), ('panic_in_cleanup', 0x64df4c0),
                    ('_rjem_je_sdallocx', 0x64df4a0), ('_Unwind_Resume', 0x63f0a50)]
        refs = []
        rel = obj.get_section_by_name('.rela'+sec.name)
        for r, (key, addr) in zip(rel.iter_relocations(), expected, strict=True):
            kind = 2 if key == 'anon.' else 9 if addr in SLOTS else 4
            sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            assert key in sym.name and (r['r_info_type'], r['r_addend']) == (kind, -4)
            off = r['r_offset']
            i, = [i for i in ins if i.address+i.size == va+off+4]
            assert i.mnemonic == ('lea' if kind == 2 else 'call')
            assert body[off:off+4] == bytes(4)
            refs.append(dict(offset=off, type=kind, addend=-4, symbol=sym.name, expected=addr))
        assert error in refs[2]['symbol'] and 'ContentDeserializer' in refs[2]['symbol']
        assert 'Unvalidatedy' in refs[3]['symbol'] and 'Content' in refs[8]['symbol']
        assert section(refs[1]['symbol'])[1].data() == data[0x7db279:0x7db284] == b'Unvalidated'
        loc_obj, loc = section(refs[5]['symbol'])
        assert struct.unpack('<QQII', loc.data()) == (0, 64, 1575, 21)
        link = loc_obj.get_section_by_name('.rela'+loc.name)
        r, = link.iter_relocations()
        assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)
        path = loc_obj.get_section(link['sh_link']).get_symbol(r['r_info_sym'])
        assert section(path.name)[1].data() == b'/rebuild/' + str(DE).encode() + b'\0'
        good = LIB['qualified']
        assert good(va, body, target, refs)
        assert not good(va, body, target[:-1], refs)
        for pos in range(len(body)):
            bad = bytearray(target)
            bad[pos] ^= 1
            assert not good(va, body, bad, refs)
        unwind = LIB['object_unwind'](obj, symbols[name][1])
        linked = LIB['frame_record'](data, f['fde'])
        compiled = bytes.fromhex(unwind['fde_hex'])
        assert len(compiled) == len(linked)+padding
        assert compiled[12:17] == linked[12:17]
        assert compiled[21:] == linked[21:] + bytes(padding)
        at, = elf.address_offsets(lsda, 40)
        assert bytes.fromhex(unwind['lsda_hex']) == data[at:at+40]
        rows.append(dict(start=va, end=end, symbol=name, source_offset=len(blob), fde=f,
                         caller=frames[parent], site=hex(site), call_hex=call.bytes.hex(),
                         source_body_sha256=digest(body), target_body_sha256=digest(target),
                         unwind=dict(**unwind, target_fde_hex=linked.hex(), object_nops=padding),
                         relocations=refs, comparison=BP.compare(body, target, refs)))
        blob += body
    return rows, blob


def check(first, repeat):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as fh:
        rows = list(csv.reader(fh, delimiter='\t'))
        for start, end, *_ in CASES:
            row, = [r for r in rows if r[0] == hex(start)]
            assert row[1] == hex(end) and row[-1] == ''
    frames = {r['start']: r for r in LIB['eh_frame_records'](data)[1]}
    rel = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in rel.iter_relocations() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    assert all(relative[k] == v for k, v in SLOTS.items())
    off, = elf.address_offsets(0x6473fb8, 24)
    assert struct.unpack_from('<QQII', data, off) == (0, 61, 1575, 21)
    path = data[0x443ca6:0x443ca6+61]
    assert path.endswith(b'/serde/src/private/de.rs')
    assert DE.read_text().splitlines()[1574][20:] == 'self.count += 1;'
    records, blob = measure(first, data, elf, frames)
    assert (records, blob) == measure(repeat, data, elf, frames)
    sources = {str(p): digest(p.read_bytes()) for p in
               (LIB['ABI'], P/'probe.rs', P/'build.sh', SRC/'l/src/lib.rs', SRC/'Cargo.lock', DE)}
    return dict(target_sha256=SHA, sources=sources, slots=SLOTS, path_sha256=digest(path),
                location_hex=data[off:off+24].hex(), records=records), blob


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    doc, blob = check(args.first, args.repeat)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    if args.register:
        windows = []
        prior = BP.load_registry(Path.cwd())['windows']
        for i, rec in enumerate(doc['records']):
            va, end = rec['start'], rec['end']
            key = f'node115-residual-content-visitor-{va:x}'
            for w in prior:
                if w['target'] == 'node115' and w['start'] < end and w['end'] > va:
                    assert w['id'] == key
            label = f'serde_core VecVisitor for Unvalidated, {CASES[i][6]} error ({va:#x})'
            windows.append(dict(id=key, label=label, target='node115', component='foundation',
                dependency='vendored-crates', start=va, end=end, evidence=ev,
                target_body_sha256=rec['target_body_sha256'],
                source=dict(path=src, offset=rec['source_offset'], encoding='binary',
                            body_sha256=rec['source_body_sha256']),
                source_kind='rustc 1.95.0 ThinLTO serde_core 1.0.229, u64 layout probe',
                boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
        for p, b in files.items():
            Path(p).write_bytes(b)
        LIB['upsert_windows'](windows, shard='research/byte-windows/dep-vendored-crates-06.json',
                              evidence={p: digest(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            assert Path(p).read_bytes() == b
    print(BP.summarize([r['comparison'] for r in doc['records']]))
