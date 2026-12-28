"""Compare two ABCI spot information writers without execution."""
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
# SpotMeta parent, key load, key, sequence call, sequence, record call,
# SideMap literal and helper, time helper and growth helper.
CASES = {
    0x2925930: (0x2926290, 0x2926311, 0x5fe992, 0x292633a, 0x220a3f0, 0x220a61b,
                0x5ea8db, 0x226ef20, 0x226cf70, 0x231e050),
    0x3c438d0: (0x3c13960, 0x3c13c0e, 0x7b9895, 0x3c13c3b, 0x4158dc0, 0x4158feb,
                0x7db945, 0x41a1a90, 0x419a5c0, 0x43bd910),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · SpotMeta spot_infos elements', '', 'ABCI, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 1d7bf13cce. Which first-party record is written by the two', 'unassigned S3 callees of these sequence writers?', '', '## Evidence', '', 'ELF virtual addresses with exclusive ends, text file offsets VA − 0x1000.', 'The existing ABCI SpotMeta writer at 0x2926290 loads ten bytes at 0x5fe992', '(`spot_infos`) at 0x2926311. The other parent, 0x3c13960, loads the same', 'key at 0x7b9895 at 0x3c13c0e. The sequence calls and their element calls', 'are checked against instructions in each parent FDE.', '', '| Sequence call → entry | Element call → FDE | Raw equal | Outside RELA |', '|---|---|---:|---:|', '| 0x292633a → 0x220a3f0 | 0x220a61b → 0x2925930–0x2925b34 | 480/516 | 480/480 |', '| 0x3c13c3b → 0x4158dc0 | 0x4158feb → 0x3c438d0–0x3c43ad4 | 487/516 | 480/480 |', '', 'Mode at +27 selects 0x82 or 0x92. Immediate stores in named mode spell', '`tokens` and `deploy_time`. The first value passes the base pointer and', '`SideMap` (seven bytes) to 0x226ef20 or 0x41a1a90. The second advances', '16 bytes and passes `Time` (four bytes) to 0x226cf70 or 0x419a5c0.', 'Allocation follows the registered SpotMeta parent. The exact defining', 'module, token type and Rust type names are inferred.', '', '## Implementation and comparison', '', '[spot.rs](spot.rs) derives Serialize with a two-word SideMap layout model', 'and a chrono NaiveDateTime wrapper. A dynamic-name root and an outlined', 'generic newtype call model the two call boundaries. Both clean builds', 'produce the same [single object symbol](bodies.bin) for two distinct', 'placements. [comparison.json](comparison.json) records raw differences,', 'operand destinations, callers, helper hashes, masks and FDEs. Two', 'relocation-qualified results, no raw-equal bodies. Raw bytes 967/1032,', 'outside RELA 960/960. Per placement only two PC32 literal operands and', 'seven PLT32 calls are masked, each four bytes with addend −4. Literal', 'contents and all 18 destinations are checked. One-byte truncations, shifted', 'starts, swapped destination lists and individual low-bit flips in every byte', 'must fail. CFI is compared after the 12-byte FDE prefix. No LSDA. Replay', 'tolerates symbol hash suffixes and source CIE distance.', '', 'The 142-byte growth helper agrees outside relocations. The SideMap', 'adapter is 5 vs 370 bytes, Time 189 vs 172. No helper credit. Payload', 'semantics, error paths inside adapters, vtables, downstream references,', 'complete unwind, original profile and whole ELF remain open. No gate', 'change or runtime claim. Next isolate the two element calls inside', '0x226ef20 and compare the token encoding.', '', '## Replay', '', 'Linux x86-64 repository root, Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).', 'Stock offline RE-006 orderbook-twap-writers lock, ThinLTO, opt-level 3,', '16 codegen units, checked overflow.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-spot-infos', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15e work/i15f; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15e --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['99a2d54887961fb1fdfb4426a843f23235b2845fdcc37c92d4dc928b4a741a9d  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '0791e952750175a30bb735fcd0fd95341ca870b07010bdf490e1371c25974b6a  build.sh', '8091224010c259f26add69537cbe484743c3cb7838a8a622818520081d47a4b8  spot.rs', '92bf6097933d641623e87be6e8e98d7633944cca28923b7a80965a574891208c  bodies.bin', '9c5e61b14f49d4584e7b0d44b0fb0d2a87faf2398aee8b01b59ea8ad7570321d  comparison.json']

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
    pair, = [x for x in source if 'opt..SpotInfo' in x[1].name and x[1]['st_size'] == 516]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    records = []
    n = len(body)
    for va, (parent, load, label, site, seq, nested, side, tokens, time, grow) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        target = code(va)
        outer = decode(parent)
        assert outer[load+7].op_str == 'edx, 0xa'
        callers = [key(outer[load], label, 'spot_infos'), edge(outer[site], 'call', seq),
                   edge(decode(seq)[nested], 'call', va)]
        ops = decode(va)
        assert bytes(ops[va+108].bytes[-2:]) == b'ns'
        assert bytes(ops[va+115].bytes[-4:]) == b'toke'
        assert bytes(ops[va+230].bytes[-8:]) == b'deploy_t'
        assert bytes(ops[va+244].bytes[-4:]) == b'time'
        assert ops[va+175].op_str == 'r14, 0x10'
        names = ['SideMap', 'tokens', 'Time', 'deploy_time'] + ['do_reserve_and_handle'] * 5
        edges = dict(SideMap=side, tokens=tokens, Time=0x459f78, deploy_time=time,
                     do_reserve_and_handle=grow)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            assert ref['addend'] == -4
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('SideMap', 'Time'):
                assert ref['type'] == 2
                key(ops[pos-3], dest, name)
                assert util['literal'](pair[0], symbol) == name.encode()
                continue
            fn = '4send' if name in ('tokens', 'deploy_time') else name
            assert ref['type'] == 4 and fn in symbol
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
    files = [P/'build.sh', P/'spot.rs', ROWS, util['JSON'], util['STAR'],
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
        key = f'node115-residual-spot-infos-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI spot_infos tokens and deploy_time MessagePack writer ({a:#x})',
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
