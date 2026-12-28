"""#115 Book user to four-field wire representation, static ELF checks."""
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
CASES = [
    ('perp', 0x38774d0, 0x38cf3b0, 0x38cf3da, 0x3bcbc80, 0x38ef6f0),
    ('spot', 0x3877640, 0x38cef40, 0x38cef66, 0x3bcb1f0, 0x38ef560),
]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 • Book user state conversion before MessagePack output', '', 'Orderbook, reference e0247d89ff. Static Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Which conversion precedes four user fields in the book writers?', '', '## Reproduce', '', 'From the repository root, with rustc 1.95.0 (59807616e), Python 3.12.3,', 'pyelftools 0.33 and Capstone 5.0.7. Only the compiler and static readers', 'run. No target or probe execution.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-book-user', 'bash "$p/build.sh" work/i11bu', 'python3 "$p/check.py" work/i11bu', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x38cef40 --stop-address=0x38cf7a5 artifacts/node/115/hl-node', '```', '', 'Use `--register` on the Python command followed by `make catalogue` for', 'registration. The build uses the MIT hybrid map collector from', 'RE-001-node115-residual-star-collect and the existing jem_abi allocation', 'probe. Edition 2021, opt-level 3, overflow checks, ThinLTO, 16 codegen', 'units, v0 symbols and saved objects. comparison.json pins the sources', 'and gives raw comparison results. bodies.bin holds both compiled extents.', '', '## Observations', '', 'Two empty S3 rows, complete .eh_frame extents in ELF VAs (.text file', 'offset = VA minus 0x1000). Independent callers first call 0x39161e0', 'or 0x3916060, then pass a temporary to the conversion and use the result', 'in a four-field writer. The first references 0x7a03fb through 0x7a03fe', '(b r U u). The second emits b r U as immediates and references the same u.', '', '| Conversion | Caller and call | Collect | Map cleanup |', '| --- | --- | --- | --- |', '| [0x38774d0,0x3877640) | 0x38cf3b0 at 0x38cf3da | 0x3bcbc80 | 0x38ef6f0 |', '| [0x3877640,0x38777b0) | 0x38cef40 at 0x38cef66 | 0x3bcb1f0 | 0x38ef560 |', '', 'The conversion reads a hybrid map at +0x20, branches on the high-bit', 'sentinel, and scales each ring span by 224. It passes 72 bytes of', 'iterator state to a collector, inserts its 32-byte result at output +0x20,', 'moves the original map to +0x40, preserves the leading 32 bytes and moves', 'a 24-byte set to +0x60. The exceptional path drops the map, conditionally', 'frees capacity times eight bytes and drops the set. The target collectors', 'scale rows by 208 (for example 0x3bcb270) and compare length to 64.', '', '## Inference and controls', '', 'These keys and widths agree with the two untriggered order maps of', 'UserStateSerde in RE-008-fam-a-order-decoders/state/l/src/book.rs.', 'The model retains all orders and also projects triggers into a second', 'map. The body establishes the conversion layout. The exact filter,', 'payload semantics and type of the first 32 bytes remain open. The', 'ring and 200-byte trigger are stand-ins. The two builds use distinct', 'crate names and word types to test layout sensitivity. Signedness and', 'the assignment of market names to VAs are arbitrary.', '', 'Taking the address of a converter that dropped the unsplit input gave', '327 bytes. Destructuring the input but returning through a function', 'pointer with the set moved last gave 371. Constructing the set first', 'and calling directly from exercise produced both 368-byte STT_FUNCs.', 'Two builds of each agree. Each matches 347 bytes raw and all 344', 'outside six four-byte PLT32/GOTPCREL fields with addend −4. The verifier', 'checks all destinations, the free and cleanup slots, unwind PLT import,', 'FDE size and CFI, and the 28-byte LSDA. Swapping bindings, truncation', 'and flipping a bit at each position fail. Two separate FDEs, one shape,', 'no raw-equal bodies.', '', 'Both collectors are 339 vs 346 bytes, both map drops 108 vs 388, and', 'the set cleanup differs at equal length 730. These are negative controls,', 'not registered windows. Next test the external driftsort call and cleanup', 'boundary in the two collectors. Caller closure, data, CIE placement and', 'whole-ELF identity remain open. No gate change.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['533e6d19985355f0035d6c8dd5ea01873af9cff6eda943b1ed6d9184e629aced  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'a29d5b57e7f35f466c924c60eb5513a856e0a7061a8338e22a9949ca56caf6a5  build.sh', '04119fc433c174d41737bee927142b2d4fb1207d507637470e17682ad0f086d4  book.rs', '10e51d900c42c18ed616a071a6161f5dc2c4dfe1d2f429d28a3a4b9bd6f0bc42  bodies.bin', '3aa7c412d4389dd7612482110bba633fc492a7bd118f0f0558f5e404173f4071  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def symbols(folder, model):
    for f in sorted(folder.glob(f'{model}.{model}.*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                yield e, s


def measure(folder, data, elf, frames):
    records = []
    blob = b''
    controls = {}

    def code(va):
        return data[va-4096:frames[va]['end']-4096]

    def decode(va):
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        return {i.address: i for i in md.disasm(code(va), va)}

    for model, va, caller, site, collector, cleanup in CASES:
        source = list(symbols(folder, model))
        (e, s), = [(e, s) for e, s in source if s.name.endswith('7convert')]
        body, refs = shared['extract'](e, s)
        target = code(va)
        assert len(body) == len(target) == 368
        call = decode(caller)
        assert (call[site].mnemonic, call[site].op_str) == ('call', hex(va))
        if va == 0x38774d0:
            keys = [0x38cf41d, 0x38cf46d, 0x38cf4b0, 0x38cf658]
        else:
            keys = [0x38cefe4, 0x38cf045, 0x38cf095, 0x38cf1ef]
        for addr, k in zip(keys, b'brUu', strict=True):
            ins = call[addr]
            if ins.mnemonic == 'lea':
                assert 'rip' in ins.op_str and data[addr+ins.size+ins.disp] == k
            else:
                assert ins.mnemonic == 'mov' and ins.op_str.startswith('byte ptr') and ins.bytes[-1] == k
        edges = [(collector, 'FilterMap'), (cleanup, 'drop_in_place'),
                 (0x64df4a0, '_rjem_je_sdallocx'), (0x392f8e0, 'SetValZST'),
                 (0x63f0a50, '_Unwind_Resume'), (0x64df4c0, 'panic_in_cleanup')]
        calls = [i for i in decode(va).values() if i.mnemonic == 'call']
        for i, ref, (dest, name) in zip(calls, refs, edges, strict=True):
            kind = 9 if dest in (0x64df4a0, 0x64df4c0) else 4
            assert name in ref['symbol'] and (ref['type'], ref['addend']) == (kind, -4)
            assert i.address + i.size == va + ref['offset'] + 4
            assert i.bytes[:-4] == (b'\xff\x15' if kind == 9 else b'\xe8')
            ref['expected'] = dest
            if dest in (collector, cleanup, 0x392f8e0):
                symbol = ref['symbol'].removeprefix('.text.')
                candidates = [pair for pair in source if pair[1].name == symbol]
                src, rows = shared['extract'](*candidates[0])
                assert all(shared['extract'](*pair) == (src, rows) for pair in candidates)
                dst = code(dest)
                control = dict(symbol=symbol, source_length=len(src), target_length=len(dst),
                               source_sha256=digest(src), target_sha256=digest(dst))
                if len(src) == len(dst):
                    control.update(comparison=bp.compare(src, dst, rows), relocations=rows)
                controls[model+'-'+hex(dest)] = control
        good = lib['qualified']
        assert good(va, body, target, refs)
        assert not good(va, body, target[:-1], refs)
        twin = CASES[1-len(records)][1]
        assert not good(twin, body, code(twin), refs)
        for pos in range(len(body)):
            bad = bytearray(target)
            bad[pos] ^= 1
            assert not good(va, body, bad, refs)
        u = lib['object_unwind'](e, s)
        unwind = lib['check_unwind'](data, elf, frames[va], u)
        records.append(dict(start=va, end=va+368, symbol=s.name, caller=caller, site=site,
                            call_hex=call[site].bytes.hex(), keys={hex(a): call[a].bytes.hex() for a in keys},
                            fde=frames[va], unwind=unwind, source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=refs, comparison=bp.compare(body, target, refs)))
        assert not blob or blob == body
        blob += body
    return dict(target_sha256=SHA, records=records, controls=controls), blob


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    assert list(elf.address_offsets(0x7a03fb, 4)) == [0x7a03fb]
    assert data[0x7a03fb:0x7a03ff] == b'brUu'
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    assert relative[0x64df4a0] == 0x635de30
    lib['check_unwind_slots'](elf, data, relative)
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text().splitlines())}
    for _, va, *_ in CASES:
        row = rows[hex(va)]
        assert not row[-1] and int(row[1], 16) == frames[va]['end']
    doc, blob = measure(root/'first', data, elf, frames)
    assert (doc, blob) == measure(root/'repeat', data, elf, frames)
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'book.rs', STAR/'rows.rs', STAR/'check.py', lib['ABI'],
                       P.parent/'RE-001-node115-residual-collection-drops/check.py')}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-book-user-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'Book user state to brUu wire representation, layout probe ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, book user conversion',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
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
