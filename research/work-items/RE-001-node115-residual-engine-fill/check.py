import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
STAR = P.parent/'RE-001-node115-residual-star-collect'
shared = runpy.run_path(str(STAR/'check.py'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
VA = 0x38c6590
BASE = P.parent/'RE-001-engine-cleanup-38f92a0'
BINDINGS = {
    0x64e80e8: VA, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
    0x64df4a0: 0x635de30, 0x64e11e0: 0x1560e30, 0x64df4c0: 0x1680cab,
}
LITERALS = {0x459fd8: b'true', 0x7a145d: b'false', 0x7a14dc: b'abci_engine'}
COPY = (0x64df508, 'memcpy')
DROP = (0x38f92a0, 'drop_in_place')
FREE = (0x64df4a0, '_rjem_sdallocx')
EDGES = [
    COPY, COPY, DROP, (0x64df480, '_rjem_malloc'), (0x459fd8, '.Lanon'),
    (0x7a145d, '.Lanon'), COPY, (0x7a14dc, '.Lanon'), (0x64e11e0, 'register'),
    FREE, COPY, (0x64df498, 'handle_error'), FREE, DROP, (0x63f0a50, '_Unwind_Resume'),
    (0x64df4c0, 'panic_in_cleanup'),
]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | ABCI engine construction and registration at 0x38c6590', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'One empty-attribution S3 row [0x38c6590,0x38c66ec), FDE 0x121e52c.', 'The question is whether the engine cleanup model also explains construction', 'and the lifetime of the string argument passed during registration.', '', '## Target evidence', '', '* The [engine tag study](../RE-008-engine-tag-counter-115/README.md) identifies', '  three callers. This check resolves the six-byte instructions at 0x2d2760c,', '  0x5a08fbc and 0x5a6c104 inside their respective FDEs through relative slot', '  0x64e80e8. The key at 0x7a14dc is exactly the eleven bytes `abci_engine`', '  passed at 0x38c664b. This ties the constructor to ABCI.', '* A local begins with qword 2. On input dword 2, the first memcpy takes', '  0x420 bytes from that local. Otherwise the second memcpy takes the input', '  and the call at 0x38c65e1 drops the local through 0x38f92a0. The two', '  sources have different initialization guarantees. Only the tag of an', '  absent value is material here.', '* Compare the selected tag with 2. Equality selects `true` at 0x459fd8', '  and 4 bytes, otherwise `false` at 0x7a145d and 5 bytes. The allocation', '  goes to the registration call through 0x64e11e0 (0x1560e30), then to', '  sized deallocation. A final copy and three 16-byte moves return the', '  selected value followed by 48 bytes from registration. The landing pad', '  also releases the string and calls 0x38f92a0 on the selected value.', '', '## Reconstruction and limits', '', "The independent Rust probe imports the repository's", '[engine aggregate](../RE-001-engine-cleanup-38f92a0/README.md) and models', 'selection with Option::map_or, followed by a temporary boolean string.', 'An inlined constructor lets the registration result reuse the fallback', 'slot at rsp+8. A single uninlined body with the same operations produced', '342 bytes and a 0x878-byte frame versus 348 and 0x848 in the ELF.', 'Option::or(None) produced 338 bytes. Those builds receive no credit.', '', 'Two clean builds give identical records and object bytes for the constructor.', '[comparison.json](comparison.json) retains the instruction differences,', 'source hashes, caller encodings, bindings, FDE and LSDA bytes. [bodies.bin](bodies.bin)', 'is the unmodified compiler function. Raw equality is 286/348. Outside the', '16 four-byte ELF RELA fields (PC32, PLT32 and GOTPCREL, addend -4), equality', 'is 284/284. Every displacement must resolve to its specified destination.', 'All three literal slices are compared against the object. CFI agrees apart', 'from FDE placement fields and all 44 LSDA bytes at 0x2d0484 agree. A', 'one-byte truncation, a shifted address and a one-bit change at every byte', "position must each fail. The same object's 1,035-byte cleanup also agrees", 'on 971/971 non-relocation bytes. It is a control only, already covered.', '', 'The Option layout, fallback expression and opaque six-word return are', 'inferences. Other equivalent source forms remain possible. The registration', 'implementation, allocator, import implementations, helper graph, caller', 'identity, original types and whole-ELF layout remain outside this comparison.', 'No runtime reachability, raw identity or component gate is claimed.', '', '## Reproduction', '', 'Run at the repository root with rustc 1.95.0, GNU/Linux x86-64, Python 3,', 'pyelftools and Capstone. The driver supplies ThinLTO roots. No node or', 'probe is run. The build may warn about the two unread output fields.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-engine-fill', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'bash "$p/build.sh" work/i12fill', 'python3 "$p/check.py" work/i12fill', 'objdump -d -Mintel --start-address=0x38c6590 --stop-address=0x38c66ec artifacts/node/115/hl-node', "objdump -drC work/i12fill/first/user.engine*.rcgu.o | sed -n '/<engine::fill>:/,/^$/p'", '```', '', 'Registration used `python3 "$p/check.py" work/i12fill --register` and', '`make catalogue`. The overlap guard permits only this ID on replay.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def measure(folder, data, elf, frames):
    source = []
    for f in sorted(folder.glob('user.engine*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    (obj, sym), = [pair for pair in source if pair[1].name.endswith('6engine4fill')]
    body, refs = shared['extract'](obj, sym)
    target = data[VA-4096:frames[VA]['end']-4096]
    assert len(body) == len(target) == 348
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    assert max(ops) == VA+348
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    for r, ref, (dest, name) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        kind = 2 if dest in LITERALS else 4 if dest in (DROP[0], 0x63f0a50) else 9
        assert (ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic == 'lea' and op.disp_size == 4
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            lit = obj.get_section(s['st_shndx']).data()
            assert lit[s['st_value']:s['st_value']+len(LITERALS[dest])] == LITERALS[dest]
            assert data[dest:dest+len(LITERALS[dest])] == LITERALS[dest]
            ref['literal'] = LITERALS[dest].decode()
        else:
            assert op.bytes[:-4] == (b'\xe8' if kind == 4 else b'\xff\x15')
        ref['expected'] = dest
    good = lib['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    assert not good(VA+1, body, target, refs)
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert not good(VA, body, corrupt, refs)
    u = lib['check_unwind'](data, elf, frames[VA], lib['object_unwind'](obj, sym))
    assert refs[2]['symbol'] == refs[13]['symbol']
    drop, = [pair for pair in source if pair[1].name == refs[2]['symbol'].removeprefix('.text.')]
    cleanup, rows = shared['extract'](*drop)
    other = data[DROP[0]-4096:frames[DROP[0]]['end']-4096]
    control = dict(start=DROP[0], symbol=drop[1].name, source_sha256=digest(cleanup),
                   target_sha256=digest(other), relocations=rows, comparison=bp.compare(cleanup, other, rows))
    assert control['comparison']['relocation_qualified']
    rec = dict(start=VA, end=VA+348, symbol=sym.name, fde=frames[VA], unwind=u,
               source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], cleanup_control=control), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    dyn = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations() if r['r_info_type'] == 8}
    assert all(relative[a] == b for a, b in BINDINGS.items())
    lib['check_unwind_slots'](elf, data, relative)
    copy, = [r for r in dyn.iter_relocations() if r['r_offset'] == COPY[0]]
    assert copy['r_info_type'] == 6 and copy['r_addend'] == 0
    assert elf.get_section(dyn['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy'
    for a, lit in LITERALS.items():
        assert list(elf.address_offsets(a, len(lit))) == [a]
    calls = []
    for a, site in [(0x2d275d0, 0x2d2760c), (0x5a08f80, 0x5a08fbc), (0x5a6bfb0, 0x5a6c104)]:
        assert a <= site < frames[a]['end'] - 5
        raw = data[site-4096:site-4096+6]
        assert raw[:2] == b'\xff\x15' and site+6+int.from_bytes(raw[2:], 'little', signed=True) == 0x64e80e8
        calls.append(dict(start=a, site=site, instruction=raw.hex()))
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[VA]['end']
    doc, blob = measure(root/'first', data, elf, frames)
    assert (doc, blob) == measure(root/'repeat', data, elf, frames)
    doc.update(callers=calls, slots={hex(k): v for k, v in BINDINGS.items()})
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'engine.rs', BASE/'engine.rs', BASE/'driver.rs', STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       P.parent/'RE-001-node115-l1map-sampler/jem.rs', Path('src/node115-base/src/l1_map.rs'),
                       P.parent/'RE-002-node115-sysroot-residual-census/harnesses/rsc4_mapdrop_e/lib/src/lib.rs')}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-engine-fill-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI engine tag and boolean registration, layout probe ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, engine tag and registration',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-abci.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    assert __debug__
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            assert f.read_bytes() == b
    print(bp.summarize([r['comparison'] for r in doc['records']]))
