"""#115 Book user conversion from four wire fields, static ELF checks."""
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
    ('spot', 0x3877250, 0x372a070, 0x372a250, 0x3bcc180, 0x38ef2b0),
    ('perp', 0x3877390, 0x3734590, 0x3734770, 0x3bcc2e0, 0x38ef150),
]
OTHER = {
    0x3877250: (0x31a8300, 0x38d03a0, 0x3f48840, 0x3f5da90),
    0x3877390: (0x3157750, 0x38d0540, 0x3f48940, 0x3f75850),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Which book-user map survives conversion?', '', 'Orderbook, static Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 8e1b0f2e4e. This follows the observed but unmatched conversion in', '[the row reader](../RE-001-node115-foundation-book-user-rows/README.md)', 'and the [reverse direction](../RE-001-node115-residual-book-user/README.md).', '', '## Reproduce', '', 'At repository root on Linux x86-64 with rustc 1.95.0 (59807616e),', 'Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, use a new work path.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-book-return', 'bash "$p/build.sh" work/return12', 'python3 "$p/check.py" work/return12', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', 'Pass `--register` to the verifier to replay the orderbook shard, followed', 'by `make catalogue`. The independent Rust probe reuses the MIT hybrid', "collection and jemalloc ABI from the two linked packets' build inputs.", 'No Cargo graph, target execution or probe execution. The script records', 'all flags, including ThinLTO, opt-level 3, 16 CGUs, overflow checks and', 'an LLVM inline threshold of 160. Keeping drop function pointers and this', 'threshold are probe choices. Neither establishes the original flags.', '', '## Evidence', '', 'All addresses are ELF VAs. Both S3 entries have empty attribution and', 'complete .eh_frame ranges. The input map visitors load User at 0x45a0ec', 'and call 0x2f660a0. Each calls a value reader and then its converter.', 'A second wrapper reserves 120 stack bytes and calls the same pair.', 'comparison.json contains all eight checked incoming calls, full body', 'hashes, source symbols, raw mismatches, FDEs, LSDAs and relocations.', '', '| Converter | Visitor call | Value reader | Wrapper call | Drop | Collect |', '| --- | --- | --- | --- | --- | --- |', '| [0x3877250,0x387738d) | 0x372a250 | 0x31a8300 | 0x38d03e4 | 0x38ef2b0 | 0x3bcc180 |', '| [0x3877390,0x38774cd) | 0x3734770 | 0x3157750 | 0x38d0584 | 0x38ef150 | 0x3bcc2e0 |', '', 'At +0x30 each compares the input word from +0x40 to 0x8000000000000001.', 'Inequality moves those 32 bytes and drops the object at +0x20. Equality', 'selects an owning iterator over +0x20, distinguishing 0x8000000000000000', 'from a ring capacity. A 72-byte iterator feeds the collector. Both paths', 'store the resulting map at output +0x20, retain the first 32 bytes, and', 'move 24 bytes from input +0x60 to output +0x40. Cleanup frees the ring', 'backing with an eight-byte stride and drops the set through 0x392f8e0.', '', '## Inference and controls', '', 'This fits a 120-byte brUu representation with an optional current map.', 'A present map wins. Otherwise the model converts each old trigger into', 'an untriggered-order variant to populate the 88-byte state. The collector', 'body is still unmatched, so the variant and payload types remain inferred.', 'The perp and spot probes use different word stand-ins. We pair perp with', "0x3877390 following the row reader's PerpDex path. Neither the integer", 'signedness nor the market can be inferred from these converters alone.', '', 'Taking b and r first and consuming the trigger field directly inside', 'unwrap_or_else yields the target cleanup and move order. An explicit', 'match dropping the legacy field in the present arm gave 327 bytes.', 'Adding a local binding for the map inside the closure gave 317 bytes but', '58 different unmasked bytes in the perp probe against 0x3877250.', '', 'Two builds per model agree. Each complete STT_FUNC matches 296/317 bytes', 'raw and 293/293 outside four PLT32 and two GOTPCREL four-byte operands', '(addend −4). Zero raw bodies, two qualified windows. No padding or helper', 'credit. The two bodies differ in binding only for drop and collect.', "The checker rejects truncation, the other body's bindings and a bit flip", 'at every byte. CFI agrees outside the CIE, initial location and LSDA', 'displacements. Both full 28-byte exception tables agree.', '', 'Source/target sizes are 200/349 for the old map drop, 339/346 for the', 'collector and 637/730 for set cleanup. The two observed collectors and', 'drop paths, remaining data and unwind placement, and whole-ELF identity', "are open. No gate change. Next resolve the collector's sort and dedup", 'calls before claiming the entry mapping.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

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
        assert len(body) == len(target) == 317
        call = decode(caller)
        assert (call[site].mnemonic, call[site].op_str) == ('call', hex(va))
        reader, wrapper, short, long = OTHER[va]
        paths = []
        for start, offset in [(caller, 0x1e0), (wrapper, 0x44), (short, 0xce), (long, 0x31b)]:
            ins = decode(start)
            i = ins[start+offset]
            assert (i.mnemonic, i.op_str) == ('call', hex(va))
            paths.append(dict(caller=start, site=i.address, instruction=i.bytes.hex()))
            if start in (caller, wrapper):
                where = caller+0x194 if start == caller else wrapper+0x12
                assert (ins[where].mnemonic, ins[where].op_str) == ('call', hex(reader))
                paths[-1].update(reader=reader, reader_site=where, reader_call=ins[where].bytes.hex())
        key = call[caller+0x144]
        assert key.mnemonic == 'lea' and key.address+key.size+key.disp == 0x45a0ec
        assert (call[caller+0x14b].mnemonic, call[caller+0x14b].op_str) == ('call', '0x2f660a0')
        assert any(i.mnemonic == 'sub' and i.op_str == 'rsp, 0x78'
                   for i in decode(wrapper).values())
        edges = [(cleanup, 'drop_in_place'), (collector, 'FromIterator'),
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
        records.append(dict(start=va, end=va+317, symbol=s.name, caller=caller, site=site,
                            call_hex=call[site].bytes.hex(), callers=paths, user_lea=key.bytes.hex(),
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
    assert list(elf.address_offsets(0x45a0ec, 4)) == [0x45a0ec]
    assert data[0x45a0ec:0x45a0f0] == b'User'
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
        key = f'node115-residual-book-return-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'Book user state from optional order map or legacy trigger map, layout probe ({a:#x})',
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
