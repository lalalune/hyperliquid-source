"""Compare two ABCI oracle snapshot writers without execution."""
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
# Outer sequence, tuple, tuple call, oracle parent, price call, guard call,
# guard target, inner collect_seq, OracleKindMap literal and reserve target.
CASES = {
    0x2d181b0: (0x2239340, 0x227d9f0, 0x227dcca, 0x2d18590, 0x2d18626,
                0x2d1869d, 0x2d4f0a0, 0x221d590, 0x5ead22, 0x231e050),
    0x38b8760: (0x4163570, 0x41ac6a0, 0x41ac97a, 0x38b8ee0, 0x38b8f74,
                0x38b8fe8, 0x38dbef0, 0x4173390, 0x7bd527, 0x43bd910),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Oracle snapshot pxs2 writers', '', 'ABCI, Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', '`artifacts/node/115/hl-node`. Base 1d7bf13cce. Can the single-field', 'snapshot inferred in the [RE-008 decoder harness](../RE-008-alt-pair-contexts/harness/l/src/pairs.rs)', 'explain both unassigned S3 records?', '', '## Evidence', '', 'ELF VAs, exclusive ends, code file offsets VA − 0x1000. The rmp-serde', 'sequence at 0x2239340 calls 0x227d9f0 on two paths. The corresponding', 'second pair is 0x4163570 → 0x41ac6a0. Each nested writer selects 0x81 or', '0x91 from mode byte +27, emits the little-endian immediate 0x32737870', '(`pxs2`) in named mode and passes the field at +0 to a sequence encoder.', '', '| Nested call | Writer FDE | Sequence | Raw equal | Outside RELA |', '|---|---|---|---:|---:|', '| 0x227dcca | 0x2d181b0–0x2d182f8 | 0x221d590 | 312/328 | 312/312 |', '| 0x41ac97a | 0x38b8760–0x38b88a8 | 0x4173390 | 316/328 | 312/312 |', '', 'The larger ABCI oracle parents at 0x2d18590 and 0x38b8ee0 write the', 'same key, call the same two sequence encoders at 0x2d18626 and 0x38b8f74,', 'then call the [shared duration guard](../RE-001-node115-residual-guard-owned/README.md).', "This shared field and the guard's ABCI map path support allocation. The", 'helper loads 96 and the 13-byte name `OracleKindMap` at 0x5ead22 or', '0x7bd527. The Rust model of three 32-byte prices uses the', '[oracle decoder](../RE-008-alt-pair-contexts/harness/l/src/oracle_hip3.rs)', 'as a lead. The inner scalar types, exact source names and defining module', 'remain inferred.', '', '## Implementation and comparison', '', '[oracle.rs](oracle.rs) derives Serialize for the snapshot and roots', 'serialization into an owned vector. Two clean builds reproduce one', '[328-byte STT_FUNC](bodies.bin) at two distinct target placements.', '[comparison.json](comparison.json) retains the raw differences, helper', 'hashes, edge bytes and FDEs. Both bodies qualify, neither is raw equal.', '628/656 raw bytes agree and 624/624 agree outside four PLT32 displacements', 'per body (four bytes each, addend −4). All eight destinations are checked.', 'Swapped call lists, one-byte shifts and truncation and a low-bit flip at', 'every individual byte must fail. CFI compared after the 12-byte FDE', 'prefix, no LSDA. Replay tolerates symbol suffix and CIE distance changes.', '', 'The 142-byte growth helper agrees outside relocations. The sequence is', '1162 vs 922 bytes. No helper or inner record credit. Next compare the', 'OracleKindMap newtype call boundaries. Downstream references, vtables,', 'complete unwind, original flags and whole-ELF identity remain open.', 'No gate change or execution claim.', '', '## Replay', '', 'Repository root on Linux x86-64, Rust/Cargo 1.95.0 (59807616e,', 'LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.', 'Stock offline RE-006 orderbook-twap-writers lock, opt-level 3,', 'checked overflow, ThinLTO and 16 codegen units.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-oracle-snapshot', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15g work/i15h; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15g --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['ce7373cab513a94c42cd8aa8575cf5a89f1571ae974e7d50fde115aa78072656  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '5a9c52c8a280ccead419885a08bdd5009a855ba1aadeafb9b8a898f0eb17afc9  build.sh', '4f53d2b86e4ac1f0eb6ea55b15de869cc639145fb50e57276a4cd44905514526  oracle.rs', 'ff7c1a2d5c9234cf30e9f2953576e823ab85c5ecc0eff48613a80bba78054ef7  bodies.bin', '198a602bd2f2f1944cf3ac2c9cd67baa8a1413a3cedfb95577a1e0608118a177  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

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

    source = list(functions(root/'stock'))
    pair, = [x for x in source if 'opt..OracleSnapshot' in x[1].name and x[1]['st_size'] == 328]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    records = []
    n = len(body)
    for va, (seq, pair_fn, site, parent, price, guard, duration, collect, label, grow) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        target = code(va)
        ops, outer, inner = decode(va), decode(parent), decode(collect)
        # Both the snapshot and the larger oracle serialize the same field.
        for op in (ops[va+102], outer[parent+114]):
            assert op.mnemonic == 'mov' and bytes(op.bytes[-4:]) == b'pxs2'
        assert inner[collect+70].op_str == 'r12d, 0x60'
        assert inner[collect+203].op_str == 'ecx, 0xd'
        callers = [edge(decode(seq)[seq+352], 'call', pair_fn),
                   edge(decode(seq)[seq+446], 'call', pair_fn),
                   edge(decode(pair_fn)[site], 'call', va),
                   edge(outer[price], 'call', collect),
                   edge(outer[guard], 'call', duration),
                   key(inner[collect+191], label, 'OracleKindMap')]
        names = ['collect_seq'] + ['do_reserve_and_handle'] * 3
        edges = dict(collect_seq=collect, do_reserve_and_handle=grow)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            assert ref['addend'] == -4
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            assert ref['type'] == 4 and name in symbol
            edge(ops[pos-1], 'call', dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                assert ctrl['comparison']['relocation_qualified']
            assert helpers.setdefault(name, ctrl) == ctrl
        assert good(va, body, target, rows)
        assert not good(va+1, body, target, rows)
        assert not good(va, body, target[:-1], rows)
        for k in range(n):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            assert not good(va, body, corrupt, rows)
        records.append(dict(start=va, end=va+n, callers=callers,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=0,
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    for r, other in zip(records, reversed(records)):
        assert not good(r['start'], body, code(r['start']), other['relocations'])
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'oracle.rs', ROWS, util['JSON'], util['STAR'],
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records,
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-oracle-snapshot-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI oracle snapshot pxs2 MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-abci.json')
    lib['upsert_windows'](windows, shard=str(shard),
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
        assert (P/'bodies.bin').read_bytes() == blob
        assert stable(json.loads((P/'comparison.json').read_bytes())) == stable(doc)
    print(bp.summarize([r['comparison'] for r in doc['records']]))
