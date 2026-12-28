"""Static optional-field writer comparison for Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = P.parent
STAR = BASE/'RE-001-node115-residual-star-collect/check.py'
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
shared = runpy.run_path(str(STAR))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
cfi = runpy.run_path(str(JSON))['cfi']
CASES = {
    0x2ceaaa0: (0x2bbdba0, 0x2bbddcc, [0x60c484, 0x60c47e],
                [0x25e8750, 0x25e9c70, 0x231dc90, 0x231e050]),
    0x37bc2a0: (0x369e6a0, 0x369e8cc, [0x79c6e0, 0x79c6e1],
                [0x41c6110, 0x3d517e0, 0x43bd550, 0x43bd910]),
}
EDGES = ['write_str', 'write_uint', 'finish_grow', 'do_reserve_and_handle']
FIELD = 'SerializeStruct$GT$15serialize_field'


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · MessagePack optional integer fields', '', 'Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Two empty-attribution S3 residuals map to one compiled rmp-serde 1.3.0', '`Compound::serialize_field` specialization. Register in', '`dep-vendored-crates-05.json` under foundation / vendored-crates.', '', '## Observation', '', '| FDE half-open | Caller FDE start | M and m call sites | M and m key VAs | Raw equal | Outside RELA |', '|---|---|---|---|---:|---:|', '| 0x2ceaaa0–0x2ceabdb | 0x2bbdba0 | 0x2bbddcc, 0x2bbddf5 | 0x60c484, 0x60c47e | 299/315 | 299/299 |', '| 0x37bc2a0–0x37bc3db | 0x369e6a0 | 0x369e8cc, 0x369e8f5 | 0x79c6e0, 0x79c6e1 | 303/315 | 299/299 |', '', 'Both callers test RCX and skip each call on zero. The callee tests the', 'named flag at offset 11, optionally writes a single-byte key, then writes an', 'unsigned integer or a nil marker (0xc0). The nil path checks capacity, can', 'return an allocation error, and does not arise at these four guarded sites.', 'The FDEs have matching compiler CFI after excluding the record prefix. Neither', 'has an LSDA. The two placements share the same 315 bytes in `bodies.bin`.', 'The disjoint target intervals count once each. No raw-equal body is claimed.', '', '| PLT32 offset | Compiler symbol fragment | First target | Second target | Helper source / target lengths |', '|---:|---|---|---|---|', '| 51 | write_str | 0x25e8750 | 0x41c6110 | 1117 / 1184, 1270 |', '| 76 | write_uint | 0x25e9c70 | 0x3d517e0 | 405 / 658, 626 |', '| 217 | finish_grow | 0x231dc90 | 0x43bd550 | 382 / 233, 233 |', '| 302 | do_reserve_and_handle | 0x231e050 | 0x43bd910 | 142 / 142, 142 |', '', 'The only code masks cover the four 4-byte compiler PLT32 operands (addend −4).', 'Each decoded E8 destination is checked separately. Swapping the two destination', 'sets, shifting a start by one, truncating a byte or flipping the low bit of', 'any target byte must fail. The 142-byte reserve helpers qualify as controls', 'only. The other helpers differ in length in this build. No helper is registered', 'here. `comparison.json` holds caller samples, compiler symbols, hashes, FDE', 'records, raw difference offsets and the stock adapter relocations. Replaying', 'in another directory changes Rust symbol hash suffixes, LLVM numeric suffixes', 'and the object FDE backward CIE pointer. The replay comparison disregards', 'these metadata fields only. The stored record retains their original values.', 'The binary and all eight target call displacements remain fully checked.', '', '## Attribution and limits', '', 'Two derived records exercise `rmp_serde::to_vec` and its fallible Vec writer.', '`Option<NonZeroU64>` explains the null niche and unsigned path. The original', 'type, outer record and market are unknown. The two sides arrays provide', 'distinct callers and have no identity credit. Three codegen units and', 'changing only the inline hint on the vendored method in a **temporary copy**', 'expose the 315-byte serializer symbol. With 16 units the three serializer', 'symbols are 291, 291 and 314 bytes. A separate build of unmodified dependencies', 'with an independently authored non-inlined forwarding function emits exactly', 'the same 315 bytes with the same four relocation roles. A plain borrowed Vec', 'probe lacked the fallible reserve path. These experiments do not establish the', 'original compiler options. Deep helper, caller, data and whole-ELF identity', 'remain open.', '', '## Replay', '', 'Use Linux x86-64 with Rust 1.95.0, cached dependencies for the existing', 'RE-011 EVM block writer Cargo.lock, Python 3, pyelftools and Capstone. Start', 'with a fresh path directly under work so the copied workspace resolves its relative', 'vendor patches. The Cargo build provides locked rlibs. No program is run.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-rmp-optional', 'd=work/optional-replay', 'bash "$p/build.sh" "$d"', 'python3 "$p/check.py" "$d"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', 'For registration use `python3 "$p/check.py" "$d" --register` followed by', '`make catalogue`. Verify with `make verify catalogue-check`.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['63a88034fbec5c604a55f8f6dda3907a5dbe58b5b0c674da0f9bc6d92bb7317d  README.md', '97d8d2d50072c01ff52d94b9296b55d8ea0ce8c10f53392d0c7dc6cd4c763c31  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '014af0e13a62cc4bd08ec1099a889b44a365ff470cbe01e6f11f6da45344ae9b  fields.rs', '160bda50f172dc583fdb841ce9d4bf5472f8948a9d86537b8dc5754dc0e14015  stock.rs', '49caf6642c1e6b04d43b551e426285f28bcc397eae15ad66bcbe2b555a23d9ce  bodies.bin', '0e1067624473e9ac2bbb53571d4b5e56813f195811677c2721854cac9408d096  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def functions(folder):
    for path in sorted(folder.glob('opt.opt.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield elf, sym


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    ledger = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    source = list(functions(root/'isolated/field'))
    pair, = [x for x in source if FIELD in x[1].name and x[1]['st_size'] == 315]
    assert 'rmp_serde..encode..Compound' in pair[1].name
    stock, = [x for x in functions(root/'stock/adapter') if '3opt3put' in x[1].name]
    control = sorted(s['st_size'] for _, s in functions(root/'isolated/control') if FIELD in s.name)
    assert control == [291, 291, 314]
    body, refs = shared['extract'](*pair)
    baseline, other = shared['extract'](*stock)
    assert body == baseline and len(body) == 315
    assert len(refs) == len(other) == 4
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    def decode(a):
        ops = list(md.disasm(data[a-4096:frames[a]['end']-4096], a))
        assert ops[-1].address+ops[-1].size == frames[a]['end']
        return {i.address: i for i in ops}
    records = []
    for va, (caller, first, keys, edges) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+315
        ops = decode(caller)
        calls = []
        for site, addr, key in zip([first, first+41], keys, b'Mm', strict=True):
            assert (ops[site].mnemonic, ops[site].op_str) == ('call', hex(va))
            assert (ops[site-20].mnemonic, ops[site-20].op_str) == ('test', 'rcx, rcx')
            assert (ops[site-17].mnemonic, ops[site-17].op_str) == ('je', hex(site+16))
            op = ops[site-15]
            assert op.mnemonic == 'lea' and op.op_str.startswith('rdx, [rip')
            assert op.address+op.size+op.disp == addr
            assert list(elf.address_offsets(addr, 1)) == [addr] and data[addr] == key
            calls.append(dict(site=site, key=chr(key), address=addr,
                              raw=data[site-20-4096:site+5-4096].hex()))
        target = data[va-4096:va+315-4096]
        ops = decode(va)
        rows, helpers = [], []
        for ref, alt, name, dest in zip(refs, other, EDGES, edges, strict=True):
            for item in (ref, alt):
                assert name in item['symbol'] and item['offset'] == ref['offset']
                assert (item['type'], item['addend']) == (4, -4)
            call = ops[va+ref['offset']-1]
            assert call.size == 5 and (call.mnemonic, call.op_str) == ('call', hex(dest))
            rows.append(dict(ref, expected=dest))
            helper, = [x for x in source if x[1].name == ref['symbol']]
            src, rel = shared['extract'](*helper)
            dst = data[dest-4096:frames[dest]['end']-4096]
            ctrl = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                        target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                ctrl.update(relocations=rel, comparison=bp.compare(src, dst, rel))
            helpers.append(ctrl)
        good = lib['qualified']
        assert good(va, body, target, rows)
        assert not good(va+1, body, target, rows)
        assert not good(va, body, target[:-1], rows)
        for k in range(len(target)):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            assert not good(va, body, corrupt, rows)
        records.append(dict(start=va, end=va+315, caller=caller, calls=calls, helpers=helpers,
                            symbol=pair[1].name, fde=frames[va], unwind=cfi(pair, data, frames[va]),
                            source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    for r, twin in zip(records, reversed(records)):
        a = r['start']
        assert not good(a, body, data[a-4096:a+315-4096], twin['relocations'])
    h = BASE/'RE-011-node115-evm-block-writers/harness'
    original = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs')
    lines = original.read_bytes().splitlines(keepends=True)
    assert lines[419].strip() == b'#[inline]'
    lines[419] = lines[419].replace(b'inline', b'inline(never)')
    assert b''.join(lines) == (root/'isolated/rmp-serde/src/encode.rs').read_bytes()
    files = [P/'build.sh', P/'stock.rs', P/'fields.rs', JSON, STAR, original,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, stock_symbol=stock[1].name,
                stock_sha256=digest(baseline), stock_relocations=other, cgu16_lengths=control,
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-rmp-optional-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='foundation', dependency='vendored-crates', target='node115', start=a, end=r['end'],
            label=f'rmp-serde 1.3.0 optional nonzero integer M m ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 isolated serialize_field',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/dep-vendored-crates-05.json')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})



def stable(doc):
    # Keep raw object metadata in the packet. Rust symbol disambiguators and
    # the compiler FDE's backward CIE pointer can change with the build path.
    def visit(item):
        if isinstance(item, dict):
            for k, v in item.items():
                if k in ('symbol', 'stock_symbol'):
                    item[k] = re.sub(r'17h[0-9a-f]{16}E(?:[.]llvm[.][0-9]+)?$', '', v)
                else:
                    visit(v)
        elif isinstance(item, list):
            for v in item:
                visit(v)
    visit(doc)
    for r in doc['records']:
        src = r['unwind']['source']
        r['unwind']['source'] = src[:8] + src[16:]
    return doc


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
        assert (P/'bodies.bin').read_bytes() == blob
        assert stable(json.loads((P/'comparison.json').read_bytes())) == stable(doc)
    print(bp.summarize([r['comparison'] for r in doc['records']]))
