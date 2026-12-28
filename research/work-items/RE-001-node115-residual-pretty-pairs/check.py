"""Compare two pretty JSON record writers without execution."""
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
pretty = runpy.run_path(str(util['JSON']))
SPOT = 0x3c434c0
VERSION = 0x2c678e0
GROW = (4, 'do_reserve_and_handle', 0x43bd910)
KEY = (4, 'serialize_key', 0x4713ba0)
EDGES = [(2, 'tokens', 0x7bbf77), (4, '5field', 0x464b6d0),
         (2, 'deploy_time', 0x7b99a2), KEY, (4, 'collect_str', 0x4592eb0),
         (9, 'memcpy', 0x64df508), GROW, (9, 'Error6syntax', 0x64e0b08), GROW,
         (2, 'internal error: entered unreachable code', 0x7db8e6),
         (2, 'location', 0x6493ad0), (9, 'panicking5panic', 0x64df730)] + [GROW]*3 + [
         (2, 'location', 0x64787e0), (9, 'panic_const_add_overflow', 0x64df520),
         (2, 'location', 0x64787c8), (9, 'panic_const_sub_overflow', 0x64df848)]
LOCATIONS = {0x6493ad0: (664, 42), 0x64787e0: (2022, 9), 0x64787c8: (2032, 9)}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · SpotInfo and exchange version pretty JSON writers', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 1ea4c907f5. Can a shared serializer strategy reproduce these two', 'different unassigned S3 extents with the first field passed as one call?', '', '## Evidence', '', 'ELF VAs with text offsets VA − 0x1000. Ends are exclusive.', '', '* ABCI 0x3c434c0–0x3c43775. The parent at 0x3c43ae0 loads', '  `spot_infos` at 0x3c43b31 and calls 0x4645480 at 0x3c43b43.', '  That function calls the writer at 0x464561f. It passes `tokens`,', '  length 6 and record base to 0x464b6d0 at 0x3c43529 and tests', '  the result for failure. Call 0x3c43553 passes `deploy_time` to', '  0x4713ba0. The record pointer advances by 16 at 0x3c43563.', '  The same parent key, field order and offsets support ABCI allocation', '  alongside [the other SpotMeta JSON writer](../RE-001-node115-residual-spot-json/README.md)', '  and [MessagePack](../RE-001-node115-residual-spot-infos/README.md).', '  The 764-byte writer handles the first key separately.', '* Exchange 0x2c678e0–0x2c67b95. The registered [ExchangeAbciParams](../RE-010-i3919-exchange-remaining-relocations/comparison.json)', '  writer 0x2c68690 calls 0x2ce46a0 at 0x2c688fb. It passes `vpv`', '  through the jump at 0x2ce46b4 to 0x25a4e00. Calls at 0x25a4f08', '  and 0x2564d0d reach 0x2564920 and this writer respectively.', '  The `version` field at +12 goes to 0x2595b00, then `time` uses', '  the base. The first helper tests a byte at 0x2595b4a. Zero', '  selects a literal null write at 0x2595b9a. The other path advances', '  by one and passes 20 bytes and a 42-byte buffer to 0x2630fd0 at', '  0x2595b77. This supports an optional 20-byte value. Its precise', '  meaning and the original type names are unknown.', '', '## Comparison', '', '[pretty.rs](pretty.rs) uses a separate generic first field function', 'and exposes it as a compilation root to keep the key dynamic. The', 'token pair models the observed space before deploy_time. The version', 'probe uses the RE-004 hex routine. Original attributes, token encoding', 'and build settings remain unknown. Without the separate root the', 'compiler specialized the key and produced 677 bytes for SpotInfo.', 'Derive alone with two words gave 748. A u32 version produced 727', 'bytes and failed to account for the null branch.', '', 'Two builds reproduce the same [two distinct symbols](bodies.bin).', 'Both complete FDEs qualify with zero raw-equal functions.', '', '| Writer | Bytes | Raw equal | Equal outside RELA | First field helper lengths, probe / node | Time helper lengths |', '| --- | ---: | ---: | ---: | ---: | ---: |', '| SpotInfo | 693 | 625 | 617/617 | 264 / 1143 | 433 / 323 |', '| Version | 693 | 617 | 617/617 | 102 / 273 | 433 / 316 |', '', 'Each has eight PLT32, six PC32 and five GOTPCREL operands of four bytes', 'with addend −4. [comparison.json](comparison.json) records all destinations,', 'dynamic slots, literals, callers, raw differences, helper comparisons', 'and unwind checks. Source paths for serde_json ser.rs differ in length', '(83 vs 59). Coordinates agree at 664:42, 2022:9 and 2032:9. FDE bytes', 'from +12 agree with no LSDA. Replay permits compiler symbol suffixes', 'and CIE distance changes. A one-byte start shift, truncation and', 'individual low-bit flips at every offset must fail.', '', 'Key and growth helpers agree outside relocations. The existing', '[action serializer comparison](../RE-010-alt-action-serializers/comparison.json)', 'places a serialize_entry instantiation at 0x2595b00. The exchange', 'caller establishes another use of it. The time helpers at 0x4592eb0', 'and 0x2506190 have existing dependency placements. The local probe', 'lengths above describe only the present compilation. No helper credit.', 'Next test the pair and optional value formatters inlined into the field', 'writers. Helper, data, vtable, unwind and whole-ELF closure remain open.', 'Static only. No gate change.', '', '## Replay', '', 'Linux x86-64 repository root with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).', 'Offline RE-006 orderbook-twap-writers lock, opt-level 3, checked', 'overflow, ThinLTO and 16 codegen units.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-pretty-pairs', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15o work/i15p; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15o --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['751f226783226e8a83cf34a61f4bd3e17a034a798f4a54410bd91493aa80e875  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'ad83543d511e78356b809b3aee6bada14341043221147bbff852c4d0c9fefadb  build.sh', '2d5544bb3cfc6ba5fda9cb572a74ae578f63643fabc891de644e8afcbecdc0b0  pretty.rs', 'b5f1abee6112ff4d6482aa030ddf98f33684d4390feaf26d0e70068ca1c5f728  bodies.bin', '1f53457bb394ee9bf1f7d4153c052873dbe457cdc2f77f77cec3efc442628f40  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def compare_one(root, va):
    if va == SPOT:
        typename = 'SpotInfo'
        edges, locations = EDGES, LOCATIONS
    else:
        assert va == VERSION
        typename = 'Version'
        alternate = {0x4713ba0: 0x26077c0, 0x4592eb0: 0x2506190,
                     0x43bd910: 0x231e050, 0x7db8e6: 0x5f2167,
                     0x6493ad0: 0x6433bb0, 0x64787e0: 0x644f200, 0x64787c8: 0x644f1e8}
        edges = [(2, 'version', 0x60e9be), (4, '5field', 0x2595b00), (2, 'time', 0x459e8c)]
        edges += [(k, n, alternate.get(a, a)) for k, n, a in EDGES[3:]]
        locations = {alternate[k]: v for k, v in LOCATIONS.items()}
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
    pair, = [x for x in source if 'opt..'+typename in x[1].name and x[1]['st_size'] == 693]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)
    target = code(va)
    if va == VERSION:
        parent = decode(0x2ce46a0)
        callers = [edge(decode(0x2c68690)[0x2c688fb], 'call', 0x2ce46a0),
                   key(parent[0x2ce46a8], 0x60cb15, 'vpv'),
                   edge(parent[0x2ce46b4], 'jmp', 0x25a4e00),
                   edge(decode(0x25a4e00)[0x25a4f08], 'call', 0x2564920),
                   edge(decode(0x2564920)[0x2564d0d], 'call', va)]
        helper = decode(0x2595b00)
        controls = {0x2595b4a: '41803e00', 0x2595b4e: '7433', 0x2595b50: '49ffc6',
                    0x2595b67: 'be2a000000', 0x2595b6c: 'b914000000',
                    0x2595b9a: 'c704306e756c6c'}
        for addr, raw in controls.items():
            assert helper[addr].bytes.hex() == raw
        version_checks = dict(instructions={hex(k): v for k, v in controls.items()},
                              formatter=edge(helper[0x2595b77], 'call', 0x2630fd0))
    else:
        parent = decode(0x3c43ae0)
        callers = [key(parent[0x3c43b31], 0x7b9895, 'spot_infos'),
                   edge(parent[0x3c43b43], 'call', 0x4645480),
                   edge(decode(0x4645480)[0x464561f], 'call', va)]
    ins = decode(va)
    slots = {addr: pretty['SLOTS'][addr] for k, _, addr in edges if k == 9}
    slots.update({addr: (8, 0x449ad3, '') for addr in locations})
    dyn = elf.get_section_by_name('.rela.dyn')
    seen = {}
    for r in dyn.iter_relocations():
        addr = r['r_offset']
        if addr in slots:
            assert addr not in seen
            seen[addr] = (r['r_info_type'], r['r_addend'],
                          elf.get_section(dyn['sh_link']).get_symbol(r['r_info_sym']).name)
    assert seen == slots
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in (root/'stock').glob('opt.*.rcgu.o')]
    helpers = {}
    for ref, (kind, name, dest) in zip(refs, edges, strict=True):
        assert (ref['type'], ref['addend']) == (kind, -4)
        ref['expected'] = dest
        sym = ref['symbol']
        op, = [i for i in ins.values() if i.address+i.size == va+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic == 'lea'
            obj, = [e for e in objs if any(s['st_size'] for s in
                    e.get_section_by_name('.symtab').get_symbol_by_name(sym) or [])]
            if dest in locations:
                coord = locations[dest]
                pretty['location'](obj, sym, coord)
                pos, = elf.address_offsets(dest, 24)
                assert struct.unpack_from('<QQII', data, pos) == (0, 59, *coord)
                assert data[0x449ad3:0x449ad3+59].endswith(b'/serde_json/src/ser.rs')
                ref['line_column'] = list(coord)
            else:
                key(op, dest, name)
                assert util['literal'](obj, sym) == name.encode()
        elif kind == 9:
            assert name in sym and 'rip' in op.op_str and op.mnemonic in ('mov', 'call')
            ref['slot'] = list(slots[dest])
        else:
            assert kind == 4 and name in sym
            edge(op, 'call', dest)
            helper, = [x for x in source if x[1].name == sym.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            info = dict(start=dest, symbol=sym, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                info.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            assert helpers.setdefault(name, info) == info
    assert good(va, body, target, refs)
    assert not good(va+1, body, target, refs)
    assert not good(va, body, target[:-1], refs)
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert not good(va, body, corrupt, refs)
    records = [dict(start=va, end=va+len(body), callers=callers,
                    helpers=helpers, symbol=pair[1].name, fde=frames[va],
                    unwind=cfi(pair, data, frames[va]), source_offset=0,
                    source_body_sha256=digest(body), target_body_sha256=digest(target),
                    relocations=refs, comparison=bp.compare(body, target, refs))]
    if va == VERSION:
        records[0]['optional_revision'] = version_checks
    return records[0], body


def check(root):
    first, a = compare_one(root, SPOT)
    second, b = compare_one(root, VERSION)
    assert first['symbol'] != second['symbol'] and a != b
    second['source_offset'] = len(a)
    records = [first, second]
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [BASE/'RE-004-node115-order-record-writers/harness/u/src/lib.rs',
             P/'build.sh', P/'pretty.rs', ROWS, util['JSON'], util['STAR'],
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records,
                sources={str(f): digest(f.read_bytes()) for f in files}), a+b


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-pretty-pairs-{a:x}'
        component, label = ('abci', 'spot_infos tokens and deploy_time') if a == SPOT else (
            'exchange', 'vpv version and time')
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component=component, target='node115', start=a, end=r['end'],
            label=f'{label} pretty JSON writer with separate first field ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde_json 1.0.154 with a separate generic first field writer',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    for w in windows:
        shard = Path('research/byte-windows') / ('fp-'+w['component']+'.json')
        lib['upsert_windows']([w], shard=str(shard),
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
