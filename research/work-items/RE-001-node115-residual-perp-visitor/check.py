"""Static verification for the serde_core Vec visitor at node #115 VA 0x38a3b90."""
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
VA, END = 0x38a3b90, 0x38a3e0c
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e60c8: 0x43bc6e0,
       0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d90a50)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
REFS = [('_rjem_je_malloc', 0x64df480), ('handle_error', 0x64df498), ('memcpy', 0x64df508),
        ('U8Deserializer', 0x4201640), ('grow_one', 0x64e60c8), DROP, FREE,
        ('anon.', 0x6473f88), ('panic_const_add_overflow', 0x64df520),
        ('drop_in_place', 0x38f9d40), CLEANUP, DROP, FREE, RESUME, CLEANUP,
        ('drop_in_place', 0x38fd4e0), RESUME, CLEANUP]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — copied-byte sequence visitor at 0x38a3b90', '', 'Node #115, Linux x86-64, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 53e331988e on origin/main. This is the empty-attribution ledger', 'row starting at 0x38a3b90. The measured body belongs to serde_core,', 'allocated under foundation as dependency vendored-crates. No gate change.', '', '## Reproduce', '', 'Run from the repository root on Linux x86-64 with Python 3.12.3, Capstone', '5.0.7, pyelftools 0.33, binutils and rustc 1.95.0 (59807616e, LLVM 22.1.2).', 'Allow about 1 GB in work/. No captured executable or probe is run.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-perp-visitor', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'root=$(mktemp -d work/visitor.XXXXXXXX)', 'bash "$p/build.sh" "$root"', 'python3 "$p/check.py" "$root"', 'objdump -d -Mintel --start-address=0x38a3b90 --stop-address=0x38a3e0c artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2f43040 --stop-address=0x2f434ae artifacts/node/115/hl-node', '```', '', 'build.sh copies the MIT RE-008-alt-state-type-decoders state harness at', 'the same path depth under work/, keeping its Cargo.toml, Cargo.lock,', 'vendored patches and profile. It substitutes the single', 'Vec<trackers::PerpDex> instantiation in the temporary exercise function.', 'Cargo builds the library offline and locked with four jobs. Two rustc', 'ThinLTO builds of probe.rs use the same library, separate output directories,', '16 codegen units, opt-level 3, checked overflow and the existing jem_abi', 'rlib. The checker reads the saved post-LTO relocatable objects. The symbol,', 'instructions, relocations and exception records must agree between builds.', 'Use the additional check.py flag --register only to write comparison.json,', 'bodies.bin and update the registry through the shard writer. Stage the', 'packet before running make catalogue.', '', '## Observations', '', 'The actual .eh_frame FDE spans ELF VAs 0x38a3b90..0x38a3e0c, 636 bytes', '(file offset 0x38a2b90 in .text). The incoming call at 0x2f434a4 belongs', 'to 0x2f43040..0x2f43ae8. Its caller builds (start, end, 0) at stack', 'offsets 0x40, 0x48 and 0x50 after checking a byte length. The measured', 'body caps the initial count at 0x800 and scales by 512. The unit input', 'at 0x38a3c75 is a single byte. Its conversion call at 0x38a3c80 goes', 'to 0x4201640. The three calls through r12 use memcpy loaded from slot', '0x64df508. The count overflow path at 0x38a3d89 references 0x6473f88', 'and the add-overflow slot 0x64df520.', '', 'The relocated Location points to a 64-byte filename at 0x4366e1 ending', 'in serde_core/src/de/value.rs, line 1096 column 17. The independent', 'object references the same line and column in the vendored 1.0.229 file.', 'The source statement increments the count in SeqDeserializer. The', 'remapped filename differs in prefix and length (67 bytes). check.py', 'follows both file references and preserves the record bytes and target', 'path hash. This data evidence and the compiled VecVisitor::visit_seq', 'specialization over Copied<slice::Iter<u8>> with rmp_serde error type', "support dependency ownership. The 512-byte layout fits the harness's", 'PerpDex type and the existing drop probes at 0x3d90a50 and 0x38f9d40.', "Neither the original field schema nor the caller's concrete Rust type", 'is established by that fit.', '', '## Comparison and limits', '', 'The complete STT_FUNC supplies bodies.bin. comparison.json retains both', 'hashes, raw differences, object symbols, all expected target operands', 'and unwind records. One relocation-qualified window, zero raw-equal', 'windows. 569/636 bytes agree raw and 564/564 agree outside the 18', 'four-byte relocation fields. Only object PLT32, GOTPCREL and PC32', 'operands with addend -4 are masked. The checker verifies each target', 'displacement, six relative slots, the memcpy import and the unwind PLT', 'binding. It rejects truncation, selected opcode mutations and one-bit', 'mutations in every relocation field. CFI bytes match after excluding', 'the linked CIE, PC and LSDA pointer fields. The 76 LSDA bytes match.', '', 'The other visitor in this build uses rmp_serde SeqAccess and measures', '666 bytes. A preliminary build with jem_abi as a local module emitted', '628 bytes for the copied-byte case, omitting sized-free arguments.', 'Neither result is registered. No data placement, original dependency', 'graph, external function identity, transitive helper closure, vtable,', 'full unwind or whole-ELF equivalence is claimed. Next compare the', 'separate 0x3899fe0 visitor with a 0x510-byte element and SeqAccess.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def objects(folder):
    for p in sorted(folder.glob('alt_state_decode_bin.*.rcgu.o')):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size']:
                yield e, s


def location(folder, symbol):
    e, s = next((e, s) for e, s in objects(folder) if s.name == symbol)
    sec = e.get_section(s['st_shndx'])
    assert s['st_value'] == 0 and sec.data_size == 24
    rel = e.get_section_by_name('.rela'+sec.name)
    r, = rel.iter_relocations()
    assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)
    f = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    filename = e.get_section(f['st_shndx']).data().rstrip(b'\0')
    assert filename == b'/rebuild/src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs'
    assert struct.unpack('<QQII', sec.data()) == (0, len(filename), 1096, 17)
    return dict(source=filename.decode(), line=1096, column=17, object_hex=sec.data().hex())


def measure(folder, data, elf, frame):
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'PerpDex', 'visit_seq'))]
    (e, s), = [(e, s) for e, s in visitors if 'SeqDeserializer' in s.name]
    assert '6Copied' in s.name and 'rmp_serde' in s.name
    _, other = next((e, s) for e, s in visitors if 'SeqAccess' in s.name)
    assert other['st_size'] == 666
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
        kind = 9 if addr in GOT or addr == 0x64df508 else 2 if addr == 0x6473f88 else 4
        assert tag in dest.name and (r['r_info_type'], r['r_addend']) == (kind, -4)
        if tag in ('U8Deserializer', 'grow_one', 'drop_in_place'):
            assert 'PerpDex' in dest.name
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == VA+offset+4]
        assert i.mnemonic == ('mov' if tag == 'memcpy' else 'lea' if kind == 2 else 'call')
        assert body[offset:offset+4] == bytes(4)
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    assert refs[5]['symbol'] == refs[11]['symbol']
    assert [i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r12'] == [
        0x38a3c59, 0x38a3ca5, 0x38a3cba]
    loc = location(folder, refs[7]['symbol'])
    good = LIB['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    for pos in [0, 0x27, 0xbf, 0xe0] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        assert not good(VA, body, bad, refs)
    u = LIB['object_unwind'](e, s)
    unwind = LIB['check_unwind'](data, elf, frame, u)
    return dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), symbol=s.name, fde=frame, unwind=unwind,
                location=loc, relocations=refs, comparison=BP.compare(body, target, refs),
                other_visitor=dict(symbol=other.name, length=other['st_size'])), body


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
    assert frame['end'] == END and frame['lsda'] == 0x2ce9f8
    caller = frames[0x2f43040]
    code = data[caller['start']-4096:caller['end']-4096]
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == 0x2f434a4]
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
    assert relative[0x6473f88] == 0x4366e1
    offset, = elf.address_offsets(0x6473f88, 24)
    loc = data[offset:offset+24]
    assert struct.unpack('<QQII', loc) == (0, 64, 1096, 17)
    path = data[0x4366e1:0x4366e1+64]
    assert path.endswith(b'/serde_core/src/de/value.rs')
    local = Path('src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs')
    assert local.read_text().splitlines()[1095][16:] == 'self.count += 1;'
    rec, blob = measure(root/'first', data, elf, frame)
    assert (rec, blob) == measure(root/'repeat', data, elf, frame)
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], P/'probe.rs', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/trackers.rs', local)}
    return dict(target_sha256=SHA, sources=hashes, caller=caller, call_hex=call.bytes.hex(),
                site=hex(call.address), slots=GOT, location_hex=loc.hex(), path_sha256=digest(path),
                records=[rec]), blob


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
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
        key = 'node115-residual-perp-visitor-38a3b90'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < END and w['end'] > VA:
                assert w['id'] == key
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label='serde_core VecVisitor::visit_seq over copied bytes, 512-byte layout (0x38a3b90)',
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
