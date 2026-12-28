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
BORROWED = BASE/'RE-001-node115-residual-funding-guard/comparison.json'
# Parent, inline err_dur_guard stores, call, g key, call, sequence caller,
# and destination VAs for collect_str, serialize_none, reserve, write_str.
CASES = {
    0x2d4f0a0: (0x2d18590, 0x2d18670, 0x2d1869d, 0x2d1885b, 0x616a71, 0x2d18888,
                0x2288020, 0x2288158, 0x227e5c0, 0x226a3b0, 0x231e050, 0x25e8bf0),
    0x38dbef0: (0x38b8ee0, 0x38b8fbd, 0x38b8fe8, 0x38b90f7, 0x7a0611, 0x38b9122,
                0x41be5b0, 0x41be6e8, 0x41b0e20, 0x41997b0, 0x43bd910, 0x41c6610),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Shared error duration guards in owned MessagePack buffers', '', 'ABCI, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 1d7bf13cce. Does the [borrowed guard record](../RE-001-node115-residual-funding-guard/README.md)', 'also reproduce both remaining owned-buffer S3 writers in this lane?', '', '## Evidence', '', 'ELF VAs with exclusive ends, code file offsets VA minus 0x1000.', 'Each parent writes the overlapping immediates `ur_guard` at +5 and', '`err_dur_` at +0 before the first call. A separate path names the field', '`g` and passes a pointer at +0xd0. Both call the same complete FDE.', '', '| FDE | Parent | err_dur_guard call | g call | Tuple call |', '|---|---|---|---|---|', '| 0x2d4f0a0–0x2d4f464 | 0x2d18590 | 0x2d1869d | 0x2d18888 | 0x2288158 |', '| 0x38dbef0–0x38dc2b4 | 0x38b8ee0 | 0x38b8fe8 | 0x38b9122 | 0x41be6e8 |', '', 'Both parents also call `mpcg` writers. [check.py](check.py) follows', '0x2e49310 → 0x22096a0 → 0x2288020 and 0x391a550 → 0x4135360 → 0x41be5b0', 'to the same two targets, including both iterator branches. Compare the', '[price key analysis](../RE-015-spot-mark-callers-115/duration-owners/README.md).', 'ABCI allocation follows the existing shared guard writers and ABCI oracle', 'field windows. This does not identify a unique defining module or imply the', 'different callers share a single runtime value.', '', 'Mode byte +27 selects 0x83 or 0x93. Named mode includes `err_duration`,', '`first_err_time`, `last_err_time` as immediate stores. The first value', 'is 0xcb and byte-swapped bits from +0. Nonzero dwords at +8 and +20', 'select time formatting. The first nil path writes 0xc0 inline and the', 'last uses a separate helper. See [duration wire evidence](../RE-015-spot-mark-callers-115/duration-wire/README.md).', '', '## Build and comparison', '', '[guard.rs](guard.rs) adds an owned serializer root to the previous inferred', 'Duration(f64) and two optional chrono NaiveDateTime fields. A control in', 'the same build reproduces the 704-byte borrowed STT_FUNC hash, relocation', 'positions and #115 comparison at 0x2d4ede0, reached from the named ABCI', 'funding field at 0x2ce8360. The 704-byte and 3-byte instances receive', 'no new credit.', '', 'Two independent builds produce one [964-byte symbol](bodies.bin) for two', 'placements. [comparison.json](comparison.json) retains raw differences,', 'call edges, FDEs, helper hashes and masks. Raw agreement is 912/964 and', '925/964 respectively. All 1824/1824 bytes outside 26 PLT32 displacements', 'agree. Each call has a four-byte field, addend −4 and verified destination.', 'Both qualify, neither is raw equal. Negative controls swap the two call', 'lists, shift each start, truncate each target and flip one bit separately', 'in every byte. No LSDA. CFI is compared after the 12-byte FDE prefix.', 'Replay tolerates compiler symbol hash suffixes and source CIE distance.', '', 'Nil and reserve helpers agree outside RELA. Both string collectors are', '325 vs 337 bytes. Their calls to 0x25e8bf0 and 0x41c6610 are checked,', 'but formatting dispatch, downstream relocations, vtables, full unwind,', 'original build options and whole-ELF identity remain open. No helper', "credit, execution or gate change. Next isolate the collector's indirect", 'formatting calls.', '', '## Replay', '', 'Run at repository root on Linux x86-64 with Python 3.12.3, pyelftools', '0.33, Capstone 5.0.7 and Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).', 'Stock offline RE-006 orderbook-twap-writers lock, ThinLTO, checked', 'overflow, opt-level 3 and 16 codegen units.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-guard-owned', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15c work/i15d; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15c --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c4d71d3c95fdeef22a1339c4a6e932355566cca3e106202a2047564cffab9316  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '4413c7d8cb83f0b4b5f6a3dea1f289e060669b1bfdc01db4503369b9f26fa7c5  build.sh', '7e8ec42c7efba88d547e3557f4905e841737f2af64e2ed2f167cb40414b85745  guard.rs', '765734bebbca8d6c1f051aed4f81df9f3063ab17a69b532a074f207d51c07f00  bodies.bin', '4e3094ae7912e45361b4b3b52fceaa8d0bb8b1939c077e346827b40694362e5e  comparison.json']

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

    def immediate(ops, addr):
        op = ops[addr]
        assert op.mnemonic == 'movabs' and op.size == 10
        return bytes(op.bytes[2:])

    source = list(functions(root/'stock'))
    candidates = [x for x in source if 'opt..Guard' in x[1].name]
    assert sorted(x[1]['st_size'] for x in candidates) == [3, 704, 964]
    good = lib['qualified']
    prior = json.loads(BORROWED.read_bytes())
    assert prior['target_sha256'] == SHA
    ref, = [r for r in prior['records'] if r['start'] == 0x2d4ede0]
    borrowed, = [x for x in candidates if x[1]['st_size'] == 704]
    raw, old_refs = shared['extract'](*borrowed)
    assert digest(raw) == ref['source_body_sha256']
    assert good(ref['start'], raw, code(ref['start']), ref['relocations'])
    for a, b in zip(old_refs, ref['relocations'], strict=True):
        assert all(a[k] == b[k] for k in ('offset', 'type', 'addend'))
    assert edge(decode(0x2ce8360)[0x2ce839c], 'jmp', ref['start'])
    key(decode(0x2ce8360)[0x2ce8371], 0x60cd8b, 'funding_err_dur_guard')

    mpcg = {
        0x2d18590: (0x2d18a10, 0x2e49310, 0x22096a0),
        0x38b8ee0: (0x38b91db, 0x391a550, 0x4135360),
    }
    n = 964
    pair, = [x for x in candidates if x[1]['st_size'] == n]
    body, refs = shared['extract'](*pair)
    records = []
    for va, (parent, tag, site, key_va, g, second, seq, third, text_fn, nil, grow, string) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        target = code(va)
        outer = decode(parent)
        suffix, prefix = immediate(outer, tag), immediate(outer, tag+15)
        assert prefix == b'err_dur_' and suffix == b'ur_guard'
        assert outer[tag+10].op_str == 'qword ptr [rcx + rax + 5], rdx'
        assert outer[tag+25].op_str == 'qword ptr [rcx + rax], rdx'
        assert outer[key_va+7].op_str == 'edx, 1'
        map_site, field, iterator = mpcg[parent]
        field_ops = decode(field)
        assert bytes(field_ops[field+60].bytes[-4:]) == b'mpcg'
        calls = decode(iterator)
        callers = [
            [dict(site=tag, raw=code(parent)[tag-parent:tag-parent+29].hex()),
             edge(outer[site], 'call', va)],
            [key(outer[key_va], g, 'g'), edge(outer[key_va+15], 'call', string),
             edge(outer[second], 'call', va)],
            [edge(outer[map_site], 'call', field), edge(field_ops[field+280], 'call', iterator),
             edge(calls[iterator+379], 'call', seq), edge(calls[iterator+533], 'call', seq),
             edge(decode(seq)[third], 'call', va)],
        ]
        names = ['collect_str', 'collect_str', 'serialize_none'] + ['do_reserve_and_handle'] * 10
        edges = dict(collect_str=text_fn, serialize_none=nil, do_reserve_and_handle=grow)
        ops = decode(va)
        assert immediate(ops, va+110) == b'err_dura'
        assert bytes(ops[va+124].bytes[-4:]) == b'tion'
        assert immediate(ops, va+245) == b'err_time'
        assert immediate(ops, va+260) == b'first_er'
        assert immediate(ops, va+489) == b'err_time'
        assert immediate(ops, va+504) == b'last_err'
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
            if name == 'collect_str':
                ctrl['string_edge'] = edge(decode(dest)[dest+168], 'call', string)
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
    files = [P/'build.sh', P/'guard.rs', ROWS, util['JSON'], util['STAR'], BORROWED,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, borrowed_control=digest(raw),
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-guard-owned-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI shared err_dur_guard owned MessagePack writer ({a:#x})',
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
