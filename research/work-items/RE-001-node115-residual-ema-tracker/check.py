"""Static ReserveAccumulator EMA writer comparison for Linux node #115."""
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
common = runpy.run_path(str(ROWS))
bp, lib, digest, SHA, cfi, shared = (common[k] for k in ('bp', 'lib', 'digest', 'SHA', 'cfi', 'shared'))
literal, functions, stable = (common[k] for k in ('literal', 'functions', 'stable'))

# FDE start -> ReserveAccumulator caller, key load, key VA, call, unique operand
# destinations in order of first occurrence, secondary sequence callers.
CASES = {
    0x2baf7f0: (0x2d22840, 0x2d22985, 0x616b04, 0x2d229aa,
                [0x25e7670, 0x25e7940, 0x60d27d, 0x25e8750, 0x25e85a0, 0x60d280,
                 0x60d285, 0x451250, 0x459f78, 0x226f130, 0x226a420, 0x60d293, 0x25e9c70],
                [(0x2243fd0, 0x2244388), (0x225cf20, 0x225d2d8)]),
    0x2baf330: (0x2d22a10, 0x2d22bce, 0x616b04, 0x2d22bf1,
                [0x451250, 0x25e8bf0, 0x459f78, 0x226cf70, 0x226a3b0,
                 0x60d293, 0x25e9f10, 0x231e050], [(0x2289490, 0x22895c8)]),
    0x3bf09c0: (0x420eb90, 0x420ed4e, 0x7c8ae8, 0x420ed71,
                [0x451250, 0x41c6610, 0x459f78, 0x419a5c0, 0x41997b0,
                 0x7bae6f, 0x3d51450, 0x43bd910], [(0x41bd660, 0x41bd798)]),
}
TAIL = ['last_sample_time', 'write_str', 'Time', 'send_time', 'serialize_none',
        'n_samples', 'write_str', 'write_uint']
DIRECT = ['write_map_len', 'write_array_len', 'num', 'write_str', 'write_f64',
          'denom', 'write_str', 'write_f64', 'decay_duration', 'write_str', 'write_f64'] + TAIL
BUFFER = TAIL + ['do_reserve_and_handle'] * 13


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · ReserveAccumulator EMA writers', '', 'Exchange, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 783c219106. Can one derived record account for the three unassigned', 'S3 extents called for the `ema` field?', '', '## Evidence', '', 'The [ReserveAccumulator comparison](../RE-008-node115-reserve-accumulator-serialize/README.md)', 'left its nested value as a stand-in. Its exchange writers load the three', 'bytes `ema` at 0x616b04 or 0x7c8ae8, call the same string writer used by', 'the nested record, and call these three full FDEs. Coordinates are ELF VAs,', 'ends exclusive, code file offsets VA minus 0x1000.', '', '| Target | Key load | Call | Buffer | Raw equal | Outside RELA |', '|---|---|---|---|---:|---:|', '| 0x2baf7f0–0x2bafa13 | 0x2d22985 | 0x2d229aa | borrowed | 471/547 | 471/471 |', '| 0x2baf330–0x2baf7e8 | 0x2d22bce | 0x2d22bf1 | owned | 1125/1208 | 1124/1124 |', '| 0x3bf09c0–0x3bf0e78 | 0x420ed4e | 0x420ed71 | owned | 1142/1208 | 1124/1124 |', '', 'Additional sequence calls at 0x2244388, 0x225d2d8, 0x22895c8 and 0x41bd798', 'show reuse. Exchange allocation follows the named field. The defining', 'module and original Rust type names remain unknown.', '', 'The borrowed writer selects map or array length five. It loads doubles', 'at +0 and +8 before emitting `num` and `denom`, then loads +16 after', '`decay_duration`. All three go to 0x25e85a0. For `last_sample_time`', 'a zero dword at +32 selects nil, otherwise the writer passes the address', 'and the four bytes `Time` to 0x226f130. The final `n_samples` reads +24', 'as an unsigned word. The owned writers inline the first three emissions.', '', '## Implementation and comparison', '', '[ema.rs](ema.rs) infers a Duration newtype over f64, an optional chrono', 'NaiveDateTime wrapper and u64 sample count. Dynamic and Date roots keep the', 'time adapter shared. Its outline models the observed call boundary. Changing', 'only `decay_duration: Duration` to `decay_duration: f64` in the probe gave', '573 and 1206 bytes. The 3-byte additional instance is excluded.', '', 'Two builds agree. [bodies.bin](bodies.bin) stores two intact STT_FUNCs once,', '1755 bytes. [comparison.json](comparison.json) records three distinct', 'placements, 2738/2963 raw bytes, 2719/2719 outside RELA, zero raw-equal', 'bodies, three qualified. Only four-byte PLT32 calls (13, 18, 18) and PC32', 'literal operands (6, 3, 3) with addend −4 are masked. All 61 destinations', 'and literal contents are checked. Swapping owned destination lists,', 'shifting a start, truncating a byte and flipping bit zero separately at', 'each byte must fail. FDE bytes from +12 agree exactly, no LSDA. Replay', 'tolerates compiler symbol suffix and CIE distance changes.', '', 'Length, nil and reserve helpers and the second owned string writer agree', 'outside their relocations. The 417-byte float helper still differs.', 'Time measures 189 vs 172, borrowed string 1270 vs 1184, first owned string', '532 vs 650 and integer writers 1966 vs 658 or 926 vs 901. No helper credit.', 'Downstream references, complete unwind, data, vtables, original build flags,', 'behavior and ELF identity remain open. No gate change. Next compare the', "time adapter's formatting and error branches.", '', '## Replay', '', 'From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, Rust/Cargo 1.95.0 (rustc 59807616e, LLVM 22.1.2).', 'The RE-006 orderbook-twap-writers lock supplies stock offline dependencies.', 'ThinLTO, 16 codegen units, checked overflow, opt-level 3. Static only.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-ema-tracker', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i15a work/i15b; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# Registration after review', 'python3 "$p/check.py" work/i15a --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['9b9fb895097607c4fa82d81ba21d3c01154e1702addc34a0983a660b4d4ad6b3  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '59a6e198009057aa72eeef5e9e26d966275794614f5b22843f27589c6bda3b8f  build.sh', '1816a7816ba8bd95c4d2f376f7ee8d2112bc9ff29cd00b36c5244e9854c03365  ema.rs', '3952a74fe34cf83830fd6df61eb0020e72d13863e4874fe57edd3c0e661bd982  bodies.bin', 'a0868b13db6840cd478ef2637dbf2d7a00aa86ecd484abe5c96e8329188b3068  comparison.json']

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
    source = list(functions(root/'stock'))
    lengths = sorted(s['st_size'] for _, s in source if 'opt..EmaTracker' in s.name)
    assert lengths == [3, 547, 1208]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def code(a):
        return data[a-4096:frames[a]['end']-4096]

    def decode(a):
        ops = list(md.disasm(code(a), a))
        assert sum(i.size for i in ops) == len(code(a))
        return {i.address: i for i in ops}

    def call(ops, addr, dest):
        i = ops[addr]
        assert i.mnemonic == 'call' and i.size == 5 and i.op_str == hex(dest)
        return dict(site=addr, destination=dest, raw=i.bytes.hex())

    records = []
    blob = b''
    good = lib['qualified']
    for va, (caller, key_site, key, site, edges, others) in CASES.items():
        direct = va == 0x2baf7f0
        n = 547 if direct else 1208
        names = DIRECT if direct else BUFFER
        dests = dict(zip(dict.fromkeys(names), edges, strict=True))
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        pair, = [x for x in source if 'opt..EmaTracker' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        if body not in blob:
            blob += body
        target = code(va)
        outer = decode(caller)
        load = outer[key_site]
        assert load.mnemonic == 'lea' and load.address+load.size+load.disp == key
        assert outer[key_site+7].op_str == 'edx, 3'
        assert list(elf.address_offsets(key, 3)) == [key] and data[key:key+3] == b'ema'
        chain = [call(outer, key_site+15, dests['write_str']), call(outer, site, va)]
        secondary = [call(decode(start), addr, va) for start, addr in others]
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = dests[name]
            symbol = ref['symbol']
            assert ref['addend'] == -4
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('num', 'denom', 'decay_duration', 'last_sample_time', 'n_samples', 'Time'):
                assert ref['type'] == 2
                op = ops[pos-3]
                assert op.mnemonic == 'lea' and op.address+op.size+op.disp == dest
                assert list(elf.address_offsets(dest, len(name))) == [dest]
                assert literal(pair[0], symbol) == data[dest:dest+len(name)] == name.encode()
                continue
            assert ref['type'] == 4 and name in symbol
            call(ops, pos-1, dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            if name == 'send_time':
                assert len(dst) == 172
                time = decode(dest)
                ctrl['time_calls'] = [int(time[dest+k].op_str, 16) for k in (65, 113)]
                assert all(time[dest+k].mnemonic == 'call' for k in (65, 113))
                assert ctrl['time_calls'][0] == {
                    0x226f130: 0x227e960, 0x41a0380: 0x41b0a80,
                    0x226cf70: 0x227e5c0, 0x419a5c0: 0x41b0e20}[dest]
            assert helpers.setdefault(name, ctrl) == ctrl
        assert good(va, body, target, rows)
        assert not good(va+1, body, target, rows)
        assert not good(va, body, target[:-1], rows)
        for k in range(n):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            assert not good(va, body, corrupt, rows)
        records.append(dict(start=va, end=va+n, key=key, key_site=key_site, key_load=load.bytes.hex(),
                            caller=caller, caller_chain=chain, secondary_calls=secondary,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=blob.index(body),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    assert len(blob) == 1755
    for r, other in ((records[1], records[2]), (records[2], records[1])):
        a = r['start']
        assert not good(a, blob[r['source_offset']:], code(a), other['relocations'])
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'ema.rs', ROWS, common['JSON'], common['STAR'],
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, lengths=lengths,
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-ema-tracker-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='exchange', target='node115', start=a, end=r['end'],
            label=f'ReserveAccumulator ema field EmaTracker MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-exchange.json')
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
