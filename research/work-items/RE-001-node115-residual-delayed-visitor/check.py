"""Static verification for the serde_core Vec visitor at node #115 VA 0x38a35f0."""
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
VA, END = 0x38a35f0, 0x38a387f
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e6028: 0x43bbf70,
       0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d8e910)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
REFS = [('_rjem_je_malloc', 0x64df480), ('handle_error', 0x64df498), ('memcpy', 0x64df508),
        ('U8Deserializer', 0x3bef1e0), ('grow_one', 0x64e6028), DROP, FREE,
        ('anon.', 0x6473f88), ('panic_const_add_overflow', 0x64df520),
        ('drop_in_place', 0x38f74f0), CLEANUP, DROP, FREE, RESUME, CLEANUP,
        ('drop_in_place', 0x38fd410), RESUME, CLEANUP]


PERP = runpy.run_path(str(P.parent/'RE-001-node115-residual-perp-visitor/check.py'))
objects, location = PERP['objects'], PERP['location']


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | Which sequence does 0x38a35f0 read?', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree 70754c8629. One empty-attribution FDE from the S3 ledger.', 'The compared function belongs to vendored serde_core 1.0.229, allocated', 'to foundation. The action-wire layout supplies a type parameter.', '', '## Reproduce', '', 'Run from the checkout root on Linux x86-64 with rustc 1.95.0 (59807616e),', 'Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-delayed-visitor', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'root=$(mktemp -d work/delayed.XXXXXXXX)', 'bash "$p/build.sh" "$root"', 'python3 "$p/check.py" "$root"', 'objdump -d -Mintel --start-address=0x38a35f0 --stop-address=0x38a387f artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x3bef1e0 --stop-address=0x3bef25d artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x3c4ce80 --stop-address=0x3c4ce99 artifacts/node/115/hl-node', '```', '', 'The build copies the RE-008-alt-state-type-decoders state harness and its', 'locked dependency graph to work/. It appends layout.rs, selects two Vec', 'readers, builds offline with four jobs and runs two ThinLTO links with', 'checked overflow, opt-level 3 and 16 codegen units. The jem_abi allocator', 'and probe main are shared with RE-001-node115-residual-perp-visitor.', 'Neither the probes nor the captured executable run. The optional', 'check.py --register flag writes the measurements through the registry', 'writer to dep-vendored-crates-06.json.', '', '## Observations', '', 'Addresses are ELF VAs and ends are exclusive. The rmp-serde caller', '0x320c660..0x320cdce calls 0x38a35f0 at 0x320cb12. The full visitor', 'ends at 0x38a387f (start file offset 0x38a25f0). At 0x38a3616 the', 'allocation bound is 0xc7c, the integer quotient of 1 MiB by 328.', '0x38a3635 multiplies the capacity by 0x148. The loop loads a byte,', 'calls 0x3bef1e0 at 0x38a36e0 and checks for tag 2 at 0x38a36ed.', 'The count overflow path references 0x6473f88. Its relocated path', 'ends in serde_core/src/de/value.rs at 1096:17, the increment in', 'SeqDeserializer. The source and target build prefixes differ.', '', "The decoder's LEA at 0x3bef204 takes the address of 0x6475638.", 'The relative relocation at +24 names 0x3c4ce80. That formatter', 'references the exact 20 bytes `struct DelayedAction` at 0x7b9c4b.', 'The object vtable, method and literal are followed independently', 'from the visitor relocation. The decoder uses the invalid-type', 'format at 0x44f07a and stores 2 in the first word. The copied-byte', 'path can reject individual bytes even though it contains the general', 'collection code. The sequence path at 0x320c817 calls 0x38a75c0,', "outside this packet's allocation.", '', '## Inference and controls', '', 'The six fields follow the independent RE-002-node115-serde-family-b', 'model and the offsets in RE-001-foundation-link-json. ActionLayout is', 'a reduced enum for the 240-byte owned payload. It cannot decode the', 'full action set. The visitor adds 16 to the row pointer at 0x38a37a4,', 'then calls 0x3d8e910 on the normal and unwind cleanup paths. The', 'compiler produces this offset when ActionLayout has a separate drop', 'function. Reproduce the failed single-root probe with', '', '```sh', 'neg=$(mktemp -d work/delayed-control.XXXXXXXX)', 'sed \'s/ use_it::<Vec<ActionLayout>>(b);//\' "$p/build.sh" >"$neg/build.sh"', 'bash "$neg/build.sh" "$neg"', 'python3 "$p/check.py" "$neg"', '```', '', 'That check must fail. The single-root object calls drop on the whole', 'row, with 573/583 unmasked bytes equal. The different offsets are', '436, 437, 439 through 445, and 530. The two-root object passes.', 'This is a probe configuration. The original compilation units are', 'unknown. The checker also rejects truncation and a separate one-bit', 'mutation at every offset, including each relocated byte.', '', '## Results and limits', '', 'bodies.bin holds the unmodified 655-byte STT_FUNC. comparison.json', 'records hashes, raw differences, call site, both helper bodies, FDE,', 'CFI, LSDA, slots and symbol names. Both builds agree. The visitor', 'matches 588/655 bytes raw and 583/583 outside 18 four-byte PC32,', 'PLT32 or GOTPCREL operands with addend -4. Each target displacement', 'is checked. The memcpy and unwind imports are resolved. All 76 LSDA', 'bytes at 0x2ce968 and CFI bytes agree, excluding the CIE pointer and', 'linked code and LSDA references. One relocation-qualified window,', 'zero raw-equal bodies. No gate changes.', '', 'For corroboration the already registered decoder at 0x3bef1e0 matches', '106/125 raw and 105/105 unmasked. The formatter at 0x3c4ce80 matches', '21/25 raw and 21/21 unmasked. Neither is counted again. Full action', 'semantics, the remaining drop and growth helpers, transitive calls,', 'data, personality and whole-ELF placement remain open. Next compare', 'the variants reached by the jump table in 0x3d8e910 to the owned', 'action payloads.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def check_decoder(folder, data, elf, frames, relative, name):
    # Follow the visitor's actual object symbol through the error vtable.
    symbols = {s.name: (e, s) for e, s in objects(folder)}

    def section(sym):
        e, s = symbols[sym]
        sec = e.get_section(s['st_shndx'])
        start = s['st_value']
        return e, sec, sec.data()[start:start+s['st_size']]

    def relocations(e, sec):
        rel = e.get_section_by_name('.rela'+sec.name)
        for r in rel.iter_relocations():
            yield r, e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])

    va = 0x3bef1e0
    e, sec, body = section(name)
    assert len(body) == frames[va]['end']-va == 125
    expected = [(39, 2, 'anon.', 0x6475638), (61, 9, 'Unexpected', 0x64dfed0),
                (83, 2, 'Expected', 0x452a050), (95, 2, 'anon.', 0x44f07a),
                (105, 4, '6custom', 0x3046740)]
    refs = []
    for (r, dest), (off, kind, key, addr) in zip(relocations(e, sec), expected, strict=True):
        assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (off, kind, -4)
        assert key in dest.name
        refs.append(dict(offset=off, type=kind, addend=-4, symbol=dest.name, expected=addr))
    target = data[va-4096:va-4096+125]
    assert LIB['qualified'](va, body, target, refs)
    assert relative[0x64dfed0] == 0x5c4f380
    assert section(refs[3]['symbol'])[2] == data[0x44f07a:0x44f07a+30]
    e, sec, table = section(refs[0]['symbol'])
    off, = elf.address_offsets(0x6475638, 32)
    assert table == data[off:off+32] == struct.pack('<4Q', 0, 0, 1, 0)
    (r, method), = relocations(e, sec)
    assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (24, 1, 0)
    assert '13DelayedAction' in method.name and '9___Visitor' in method.name
    fmt = relative[0x6475638+24]
    assert fmt == 0x3c4ce80 and frames[fmt]['end'] == fmt+25
    e, sec, formatter = section(method.name)
    (r, text), = relocations(e, sec)
    assert (r['r_offset'], r['r_info_type']) == (14, 2)
    start = text['st_value'] + r['r_addend'] + 4
    label = e.get_section(text['st_shndx']).data()[start:start+20]
    assert label == data[0x7b9c4b:0x7b9c4b+20] == b'struct DelayedAction'
    ref = dict(offset=14, type=2, addend=r['r_addend'], symbol=text.name or e.get_section(text['st_shndx']).name,
               expected=0x7b9c4b)
    fmt_target = data[fmt-4096:fmt-4096+25]
    assert LIB['qualified'](fmt, formatter, fmt_target, [ref])
    return dict(start=va, symbol=name, object_hex=body.hex(), relocations=refs,
                comparison=BP.compare(body, target, refs), vtable_hex=table.hex(),
                formatter=dict(start=fmt, symbol=method.name, object_hex=formatter.hex(),
                               relocation=ref, comparison=BP.compare(formatter, fmt_target, [ref]),
                               literal=label.decode()))


def measure(folder, data, elf, frame):
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'DelayedAction', 'visit_seq'))]
    (e, s), = [(e, s) for e, s in visitors if 'SeqDeserializer' in s.name]
    assert '6Copied' in s.name and 'rmp_serde' in s.name
    _, other = next((e, s) for e, s in visitors if 'SeqAccess' in s.name)
    assert other['st_size'] == 669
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
            assert ('ActionLayout' if addr in (0x3d8e910, 0x38f74f0) else 'DelayedAction') in dest.name
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == VA+offset+4]
        assert i.mnemonic == ('mov' if tag == 'memcpy' else 'lea' if kind == 2 else 'call')
        assert body[offset:offset+4] == bytes(4)
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    assert refs[5]['symbol'] == refs[11]['symbol']
    assert [i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r12'] == [
        0x38a36b9, 0x38a3703, 0x38a3718]
    loc = location(folder, refs[7]['symbol'])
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
    assert frame['end'] == END and frame['lsda'] == 0x2ce968
    caller = frames[0x320c660]
    code = data[caller['start']-4096:caller['end']-4096]
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == 0x320cb12]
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
    decoder = check_decoder(root/'first', data, elf, frames, relative, rec['relocations'][3]['symbol'])
    assert decoder == check_decoder(root/'repeat', data, elf, frames, relative, decoder['symbol'])
    assert frames[0x3d8e910]['end'] == 0x3d8fa1d
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(data[VA-4096:END-4096], VA)}
    assert ins[0x38a3616] == ('cmp', 'rax, 0xc7c') and 0x100000 // 328 == 0xc7c
    assert ins[0x38a3635] == ('imul', 'r14, rax, 0x148')
    assert ins[0x38a36ed] == ('cmp', 'rbp, 2')
    assert ins[0x38a37a4] == ('add', 'rdi, 0x10')
    assert ins[0x38a37c0] == ins[0x38a382f] == ('call', '0x3d8e910')
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], PERP['P']/'probe.rs', P/'layout.rs', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/small.rs', local)}
    return dict(target_sha256=SHA, sources=hashes, decoder=decoder, caller=caller, call_hex=call.bytes.hex(),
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
        key = 'node115-residual-delayed-visitor-38a35f0'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < END and w['end'] > VA:
                assert w['id'] == key
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label='serde_core VecVisitor::visit_seq over copied bytes, DelayedAction layout (0x38a35f0)',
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
