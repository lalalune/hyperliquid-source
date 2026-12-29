"""Compare the staking Proposal writer without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, functions, cfi, stable = (util[k] for k in ('shared', 'functions', 'cfi', 'stable'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
VA = 0x3c32760
STR = ('write_str', 0x41c6110)
EDGES = [('write_map_len', 0x3d4f6d0), ('write_array_len', 0x3d50270),
         ('title', 0x7ba1b3), STR, STR, ('description', 0x7b9afa), STR, STR,
         ('end', 0x7ba1b8), STR, ('Time', 0x459f78), ('send_time', 0x41a0380),
         ('votes', 0x7ba1bb), STR, ('VecDeque', 0x4561f00), ('collect_seq', 0x412d830),
         ('proposer', 0x459ad0), STR, ('User', 0x4200500),
         ('quorum', 0x3d323f0), ('category', 0x3d32490)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Staking Proposal writer', '', 'Staking, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 3fa7fb07e4. Can the complete Proposal writer left open by the', '[staking record comparison](../RE-008-node115-staking-record-writers/README.md)', 'be reproduced with a shared L1Map and an outlined Time conversion?', '', '## Evidence', '', 'ELF VAs, code offsets VA − 0x1000. The ABCI field writer at 0x3d30d90', 'loads `c_staking` at 0x3d30db7. Call 0x3d31094 enters 0x3d30a90, which', 'loads `proposals` at 0x3d30aae. It calls 0x417d5a0 at 0x3d30ba9. Its', 'call at 0x417d8a4 reaches the complete 0x3c32760–0x3c32a75 FDE. The', 'nested value is allocated to staking. See the [outer map field evidence](../RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/README.md).', '', 'The writer selects map or array length seven. It writes title and', 'description from string parts +8/+16 and +32/+40, passes +88 with', '`Time` for end, and selects two representations at +48 for votes.', 'The deque arm calls 0x4561f00. The resulting iterator feeds 0x412d830.', 'The proposer at +100 calls 0x4200500, then +80 and +120 go to field', 'writers 0x3d323f0 and 0x3d32490. Both keys are checked separately.', "The latter's table at 0x7b96e4 leads in index order to accelerated,", 'constitutional, ecosystem and electoral. The alternate order from the', 'RE-002 type library left the outer extent unchanged but matched only', '121/211 raw bytes of that helper and failed outside its relocations.', '', '## Implementation and comparison', '', '[proposal.rs](proposal.rs) adapts the MIT RE-002 trading-state-encoders', 'Proposal and Vote models with the RE-008 category order. The borrowed', 'RE-004 hex routine writes 20-byte addresses. The L1Map source comes from', 'RE-002. [build.sh](build.sh) enables its inline-maps feature and gives', 'iter an inline(always) hint in the build directory only. The probe with', 'the feature alone gave 666 bytes with a separate iterator constructor.', 'The hints and the shared dynamic-name Time root are compilation choices.', 'They do not identify original attributes, type names or build flags.', '', 'Two builds agree. The [789-byte symbol](bodies.bin) has 720 raw equal', 'bytes and 705/705 equal outside RELA. Only 15 PLT32 calls and six PC32', 'data operands are masked, all four bytes with addend −4. One qualified', 'window, zero raw-equal bodies. [comparison.json](comparison.json) stores', 'all destinations, callers, literal and category checks, raw differences,', 'helper comparisons and unwind. FDE bytes from +12 agree, no LSDA.', 'Replay tolerates symbol suffix and CIE distance changes. Truncation, a', 'one-byte start shift and individual low-bit changes at all 789 offsets', 'must fail.', '', 'The 108-byte deque iterator matches raw. Length, string, user, quorum', 'and category helpers agree outside RELA. Time is 189 vs 172 bytes,', 'vote collection 1892 vs 1451. No helper credit. Downstream destinations,', 'data, vtables, full unwind, source provenance of inferred types and', 'whole-ELF identity remain open. Next compare the inlining of map entry', 'serialization in the vote collector. No execution or gate change.', '', '## Replay', '', 'From repository root, Linux x86-64 with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).', 'Offline RE-006 orderbook-twap-writers lock, opt-level 3, checked', 'overflow, ThinLTO, 16 codegen units.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-staking-proposal', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15k work/i15l; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15k --register', 'make catalogue', 'make verify catalogue-check', '```']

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

    source = list(functions(root/'stock'))
    pair, = [x for x in source if 'opt..Proposal' in x[1].name and x[1]['st_size'] == 789]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    va = VA
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)
    target = code(va)
    state, proposals = decode(0x3d30d90), decode(0x3d30a90)
    chain = [key(state[0x3d30db7], 0x7ba37f, 'c_staking'),
             edge(state[0x3d31094], 'call', 0x3d30a90),
             key(proposals[0x3d30aae], 0x7ba01a, 'proposals'),
             edge(proposals[0x3d30ba9], 'call', 0x417d5a0),
             edge(decode(0x417d5a0)[0x417d8a4], 'call', va)]
    ops = decode(va)
    category = decode(0x3d32490)
    table = 0x7b96e4
    load = category[0x3d324cd]
    assert load.mnemonic == 'lea' and load.address+load.size+load.disp == table
    assert list(elf.address_offsets(table, 16)) == [table]
    branches = []
    entries = [(0x7ba2b7, 'accelerated'), (0x7ba2c2, 'constitutional'),
               (0x7ba2d0, 'ecosystem'), (0x7ba2d9, 'electoral')]
    for rel, (address, label) in zip(struct.unpack_from('<4i', data, table), entries, strict=True):
        branches.append(key(category[table+rel], address, label))
    helpers = {}
    for ref, (name, dest) in zip(refs, EDGES, strict=True):
        pos = va+ref['offset']
        sym = ref['symbol']
        assert ref['addend'] == -4
        ref['expected'] = dest
        if name in ('title', 'description', 'end', 'Time', 'votes', 'proposer'):
            assert ref['type'] == 2
            key(ops[pos-3], dest, name)
            assert util['literal'](pair[0], sym) == name.encode()
            continue
        field = name in ('quorum', 'category')
        assert ref['type'] == 4 and ('serialize_field' if field else name) in sym
        edge(ops[pos-1], 'call', dest)
        helper, = [x for x in source if x[1].name == sym.removeprefix('.text.')]
        src = helper[0].get_section(helper[1]['st_shndx']).data()
        dst = code(dest)
        info = dict(start=dest, symbol=sym, source_length=len(src), target_length=len(dst),
                    source_sha256=digest(src), target_sha256=digest(dst))
        if field:
            info['key'] = key(decode(dest)[dest+(30 if name == 'quorum' else 31)],
                              0x7ba1c0 if name == 'quorum' else 0x459690, name)
        if len(src) == len(dst):
            section = helper[0].get_section(helper[1]['st_shndx'])
            rels = []
            if helper[0].get_section_by_name('.rela'+section.name):
                _, rels = shared['extract'](*helper)
            info.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            assert info['comparison']['relocation_qualified']
        assert helpers.setdefault(name, info) == info
    assert good(va, body, target, refs)
    assert not good(va+1, body, target, refs)
    assert not good(va, body, target[:-1], refs)
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert not good(va, body, corrupt, refs)
    records = [dict(start=va, end=va+len(body), callers=chain,
                    helpers=helpers, category_branches=branches, symbol=pair[1].name, fde=frames[va],
                    unwind=cfi(pair, data, frames[va]), source_offset=0,
                    source_body_sha256=digest(body), target_body_sha256=digest(target),
                    relocations=refs, comparison=bp.compare(body, target, refs))]
    original = BASE/'RE-002-node115-trading-state-encoders/harness/l/src/l1_map.rs'
    inline = original.read_bytes().replace(b'    pub fn iter', b'    #[inline(always)] pub fn iter')
    assert inline == (root/'stock/l1_map.rs').read_bytes()
    assert (root/'stock/proposal.rs').read_bytes() == (P/'proposal.rs').read_bytes()
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'proposal.rs', original,
             BASE/'RE-004-node115-order-record-writers/harness/u/src/lib.rs', ROWS, util['JSON'], util['STAR'],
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
        key = f'node115-residual-staking-proposal-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='staking', target='node115', start=a, end=r['end'],
            label=f'Staking Proposal MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-staking.json')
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
