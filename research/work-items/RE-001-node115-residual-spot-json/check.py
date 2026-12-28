"""Compare the ABCI spot information pretty JSON writer without execution."""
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
VA = 0x2925b40
GROW = (4, 'do_reserve_and_handle', 0x231e050)
KEY = (4, 'serialize_key', 0x26077c0)
EDGES = [(2, 'tokens', 0x5feda3), KEY, (4, 'SideMap', 0x22f8440),
         (2, 'deploy_time', 0x5fea65), KEY, (4, 'collect_str', 0x2506190),
         (9, 'memcpy', 0x64df508), GROW,
         (2, 'internal error: entered unreachable code', 0x5f2167),
         (2, 'location', 0x6433bb0), (9, 'panicking5panic', 0x64df730)] + [GROW]*5 + [
         (2, 'location', 0x6440c20), (9, 'panic_const_add_overflow', 0x64df520),
         (2, 'location', 0x6440bf0), (9, 'panic_const_sub_overflow', 0x64df848)]
LOCATIONS = {0x6433bb0: (664, 42), 0x6440c20: (2022, 9), 0x6440bf0: (2032, 9)}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · SpotMeta pretty JSON element', '', 'ABCI. Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 1d7bf13cce. Does the two-field SpotInfo record also account for the', 'pretty JSON writer with a separate token helper?', '', '## Evidence', '', 'ELF VAs, text file offsets VA − 0x1000. At 0x2925fe1 the parent loads', '`spot_infos` at 0x5fe992, the same key as the ABCI', '[SpotMeta MessagePack writer](../RE-001-node115-residual-spot-infos/README.md).', 'Call 0x2925ff3 enters 0x25a3830. Its call at 0x25a39cf enters the single', 'unassigned S3 FDE 0x2925b40–0x2925e3c exclusive. Keys `tokens` at 0x5feda3', 'and `deploy_time` at 0x5fea65 use 0x26077c0. The first value passes the', 'base to 0x22f8440 and checks RAX for failure at 0x2925bef. The time at', '+16 uses 0x2506190. Allocation follows SpotMeta. The source module and', 'names are inferred.', '', '## Comparison and limits', '', '[pretty.rs](pretty.rs) uses serde derive and serde_json 1.0.154. A pair of', 'u64 or simple token newtypes lost the first error test and yielded 748', 'bytes. Two Option<NonZeroU64> layout stand-ins retain the fallible boundary.', 'This models the two words for the outer call only. There is no claim that', 'the actual tokens are optional or that the inner encoding is correct.', 'Version is a sibling compilation root and receives no credit.', '', 'Two clean builds reproduce the [764-byte STT_FUNC](bodies.bin). One', 'qualified result, zero raw-equal bodies. [comparison.json](comparison.json)', 'records 684/764 raw bytes equal, 684/684 outside RELA. Ten PLT32 calls,', 'six PC32 data references and four GOTPCREL operands each span four bytes', 'with addend −4. All destinations, dynamic slots and literals are checked.', 'The three serde_json ser.rs locations agree at 664:42, 2022:9 and 2032:9.', 'Source paths differ (83 vs 59 bytes). The target path lacks the version.', 'The FDE from +12 agrees with no LSDA. Replay tolerates compiler symbol', 'suffixes and source CIE distance. Start shift, truncation and an individual', 'low-bit flip at every byte are rejected.', '', 'Key and growth helpers agree outside relocations. SideMap measures 968 vs', '749 and time collection 433 vs 316. No helper credit. Next recover the', "token helper's fallible path and isolate the 693-byte 0x3c434c0 variant.", 'Complete data, vtable, unwind, helper and build closure remain open.', 'No runtime or identity gate claim.', '', '## Replay', '', 'Linux x86-64 repository root with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).', 'Offline stock RE-006 orderbook-twap-writers lock, opt-level 3,', 'checked overflow, ThinLTO and 16 codegen units.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-spot-json', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15i work/i15j; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15i --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['6b401506b1f1f60ed5fb66cb04516fc444b1b42dcbc8b20c273331095001b30e  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'e2628f446bcedca867db44b1ab367bc1e1bc503b1c8b504558c5bf73c777a163  build.sh', '40904c4e688f6d9c886b22e32f75ba8d2dc6af5ee5728ca389848d6bb0f25db8  pretty.rs', '33024a88e36a9f5cdeb5dbdd6ea875a0d58aaa5175720a3f1c7631db00502b0c  bodies.bin', '445fa9bf9c857d07ea2b44e4715de5d1427495cff641405d970db33ab4b41b3c  comparison.json']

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
    pair, = [x for x in source if 'opt..SpotInfo' in x[1].name and x[1]['st_size'] == 764]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    va = VA
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)
    target = code(va)
    parent = decode(0x2925f90)
    callers = [key(parent[0x2925fe1], 0x5fe992, 'spot_infos'),
               edge(parent[0x2925ff3], 'call', 0x25a3830),
               edge(decode(0x25a3830)[0x25a39cf], 'call', va)]
    ins = decode(va)
    slots = {addr: pretty['SLOTS'][addr] for k, _, addr in EDGES if k == 9}
    slots.update({addr: (8, 0x449ad3, '') for addr in LOCATIONS})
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
    for ref, (kind, name, dest) in zip(refs, EDGES, strict=True):
        assert (ref['type'], ref['addend']) == (kind, -4)
        ref['expected'] = dest
        sym = ref['symbol']
        op, = [i for i in ins.values() if i.address+i.size == va+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic == 'lea'
            obj, = [e for e in objs if any(s['st_size'] for s in
                    e.get_section_by_name('.symtab').get_symbol_by_name(sym) or [])]
            if dest in LOCATIONS:
                coord = LOCATIONS[dest]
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
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'pretty.rs', ROWS, util['JSON'], util['STAR'],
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
        key = f'node115-residual-spot-json-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI spot_infos tokens and deploy_time pretty JSON writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and serde_json 1.0.154 with token layout stand-ins',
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
