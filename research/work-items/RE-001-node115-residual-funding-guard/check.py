"""Compare two ABCI funding error duration guard writers without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, functions, cfi, stable = (util[k] for k in ('shared', 'functions', 'cfi', 'stable'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
CASES = {
    0x2d4ede0: ('stock', 704, 0x2ce8360, 0x60cd8b, 0x2d18e80, 0x2d18f6e, 0x616996,
                [0x25e7670, 0x25e7940, 0x616e61, 0x25e8750, 0x25e85a0, 0x616e6d,
                 0x227e960, 0x616e7b, 0x226a420, 0x231dc90, 0x231e050]),
    0x38dc2c0: ('outlined', 727, 0x3d331c0, 0x7ba388, 0x38b9390, 0x38b947d, 0x7a04f9,
                [0x3d4f6d0, 0x3d50270, 0x7a15e8, 0x41c6110, 0x4199450, 0x7a15f4,
                 0x41b0a80, 0x7a1602, 0x4199820, 0x43bd550, 0x43bd910]),
}
FIELDS = ('err_duration', 'first_err_time', 'last_err_time')


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Funding error guard MessagePack writers', '', 'ABCI, static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 6fbce5931b. Can the same Rust fields explain both unassigned S3', 'writer extents even though their floating-point calls differ?', '', '## Evidence', '', 'Addresses are ELF VAs, code file offsets VA − 0x1000. The two existing', 'ABCI field wrappers load the 21 bytes of `funding_err_dur_guard` at', '0x60cd8b and 0x7ba388 respectively. Each tail-jumps to one complete row', 'writer. Separate callers also pass the shorter key `err_dur_guard`.', 'This allocation follows the named state field. The type is shared and', 'exclusive ownership by funding logic cannot be inferred. See also the', '[independent slot 11 analysis](../RE-009-node115-rmp-funding-error-guard/README.md).', '', '| FDE, end exclusive | Field tail jump | Second call | Raw equal | Outside RELA |', '|---|---|---|---:|---:|', '| 0x2d4ede0–0x2d4f0a0 | 0x2ce839c | 0x2d18f6e | 648/704 | 648/648 |', '| 0x38dc2c0–0x38dc597 | 0x3d331fc | 0x38b947d | 682/727 | 671/671 |', '', 'Named and array paths both have three fields. The double at offset zero', 'is loaded after the optional key write. Its callee writes marker 0xcb at', '0x25e85c9 or 0x419947a. Each time at +8 and +20 is independently present', 'when its first dword is nonzero. Present values call 0x227e960 or', '0x41b0a80, which forward strings to the same writer as the keys. Absent', 'values write 0xc0 inline for the first and via the nil helper for the last.', 'The two branches do not omit fields. The first occurrence can return an', 'allocation error. The nil helpers store 0xc0 at 0x226a454 and 0x4199854.', '', '## Implementation and comparison', '', '[guard.rs](guard.rs) uses a derived Duration(f64) and two optional chrono', 'NaiveDateTimes. These are inferred types. A bare f64 probe hoisted its load', 'before the first key and measured 736 and 739 bytes. A serialize_with', 'forwarder gave the same matching extents as the newtype, so these bytes do', 'not identify a unique source type. Stock rmp-serde 1.3.0 reproduces the first', 'writer, including its call to rmp write_f64. Keeping serialize_f64 out of', 'line in a temporary copy reproduces the second. Two clean builds agree.', '', '[bodies.bin](bodies.bin) holds the two unchanged Rust STT_FUNCs in table', 'order. [comparison.json](comparison.json) records raw differences, caller', 'bytes, helper comparisons, object symbols, FDEs and operand destinations.', 'Both bodies qualify, 1,330/1,431 raw bytes and 1,319/1,319 outside RELA,', 'zero raw-equal bodies and zero unmatched in the selection. The only masks', 'per body are eleven four-byte PLT32 calls and three four-byte PC32 literal', 'references, all with addend −4. All destinations and literal contents are', 'checked separately. Each one-byte truncation, start shift and individual', 'low-bit flip across both extents must fail. CFI after the 12-byte FDE', 'prefix agrees, no LSDA. Replay ignores object CIE distance and compiler', 'symbol hash suffixes, including anonymous literals, after checking bytes.', '', 'Length, nil and reserve helpers and the second string helper match outside', 'their relocations. The 417-byte write_f64 helper has 398 equal bytes and', 'still differs outside relocations. The other floating-point helper measures', '56 vs 486 bytes. String collection is 325 vs 337, growth 382 vs 233, first', 'string writer 1,270 vs 1,184. No helper credit. Original flags, downstream', 'calls, formatting, data and vtables, complete unwind and whole-component', 'identity remain open. Next isolate the 486-byte float serializer. No gate', 'change or runtime claim.', '', '## Replay', '', 'From repository root on Linux x86-64 with Rust/Cargo 1.95.0 (59807616e,', 'LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.', 'The existing RE-006 orderbook-twap-writers lockfile supplies the offline', 'dependencies. Both builds use four jobs, opt-level 3, checked overflow,', 'ThinLTO and 16 codegen units. No probe or captured program is executed.', '', '```sh', 'q=research/work-items/RE-001-node115-residual-funding-guard', '(cd "$q" && sha256sum -c MANIFEST.sha256)', 'for d in work/i14a work/i14b; do', '    bash "$q/build.sh" "$d"', '    python3 "$q/check.py" "$d"', 'done', '# For registration after review', 'python3 "$q/check.py" work/i14a --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    ledger = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def code(a):
        return data[a-4096:frames[a]['end']-4096]

    def decode(a):
        ops = list(md.disasm(code(a), a))
        assert sum(i.size for i in ops) == len(code(a))
        return {i.address: i for i in ops}

    def edge(op, name, dest):
        assert op.mnemonic == name and op.size == 5 and op.op_str == hex(dest)
        return dict(site=op.address, destination=dest, raw=op.bytes.hex())

    def key(op, addr, name):
        assert op.mnemonic == 'lea' and op.address+op.size+op.disp == addr
        assert list(elf.address_offsets(addr, len(name))) == [addr]
        assert data[addr:addr+len(name)] == name.encode()
        return dict(site=op.address, address=addr, name=name, raw=op.bytes.hex())

    records = []
    blob = b''
    good = lib['qualified']
    for va, (mode, n, wrapper, field, oracle, site, guard, dests) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        source = list(functions(root/mode))
        pair, = [x for x in source if 'opt..Guard' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        target = code(va)
        outer, other = decode(wrapper), decode(oracle)
        assert outer[wrapper+24].op_str == 'edx, 0x15'
        callers = [
            [key(outer[wrapper+17], field, 'funding_err_dur_guard'), edge(outer[wrapper+60], 'jmp', va)],
            [key(other[site-45], guard, 'err_dur_guard'), edge(other[site], 'call', va)],
        ]
        floating = 'write_f64' if mode == 'stock' else 'serialize_f64'
        names = ['write_map_len', 'write_array_len', FIELDS[0], 'write_str', floating,
                 FIELDS[1], 'write_str', 'collect_str', FIELDS[2], 'write_str', 'collect_str',
                 'serialize_none', 'finish_grow', 'do_reserve_and_handle']
        edges = dict(zip(dict.fromkeys(names), dests, strict=True))
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            assert ref['addend'] == -4
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in FIELDS:
                assert ref['type'] == 2
                key(ops[pos-3], dest, name)
                assert util['literal'](pair[0], symbol) == name.encode()
                continue
            assert ref['type'] == 4 and name in symbol
            edge(ops[pos-1], 'call', dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if name in (floating, 'serialize_none'):
                offset, tag = (52, '0xc0') if name == 'serialize_none' else (41 if n == 704 else 42, '0xcb')
                marker = decode(dest)[dest+offset]
                assert marker.mnemonic == 'mov' and marker.op_str.endswith(', '+tag)
                ctrl['marker'] = dict(site=marker.address, raw=marker.bytes.hex())
            if name == 'collect_str':
                ctrl['string_edge'] = edge(decode(dest)[dest+168], 'call', edges['write_str'])
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                assert ctrl['comparison']['relocation_qualified'] == (name != 'write_f64')
            assert helpers.setdefault(name, ctrl) == ctrl
        assert good(va, body, target, rows)
        assert not good(va+1, body, target, rows)
        assert not good(va, body, target[:-1], rows)
        for k in range(n):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            assert not good(va, body, corrupt, rows)
        records.append(dict(start=va, end=va+n, mode=mode, callers=callers,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
        blob += body
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    original = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs')
    lines = original.read_bytes().splitlines(keepends=True)
    assert b'fn serialize_f64' in lines[635]
    lines.insert(635, b'    #[inline(never)]\n')
    assert b''.join(lines) == (root/'outlined/rmp-serde/src/encode.rs').read_bytes()
    files = [P/'build.sh', P/'guard.rs', ROWS, util['JSON'], util['STAR'], original,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records,
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-funding-guard-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI funding_err_dur_guard MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0 with stock or outlined serialize_f64',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-abci.json')
    lib['upsert_windows'](windows, shard=str(shard),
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
        assert (P/'bodies.bin').read_bytes() == blob
        assert stable(json.loads((P/'comparison.json').read_bytes())) == stable(doc)
    print(bp.summarize([r['comparison'] for r in doc['records']]))
