"""Static user EVM state writer comparison for Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
STAR = BASE/'RE-001-node115-residual-star-collect/check.py'
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
shared = runpy.run_path(str(STAR))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
cfi = runpy.run_path(str(JSON))['cfi']
CASES = {
    0x2c6d280: (0x2ce9400, 0x60cf83, 0x223c800, 0x223cb82,
                [0x25e7670, 0x25e7940, 0x60ea03, 0x25e8750, 0x25e9c70,
                 0x60c480, 0x60d269, 0x25eab50, 0x60c47f, 0x459f78, 0x226f130,
                 0x231dc90, 0x231e050]),
    0x3c2fec0: (0x3d2ebe0, 0x7ba580, 0x417ad70, 0x417b0f2,
                [0x3d4f6d0, 0x3d50270, 0x7bbe48, 0x41c6110, 0x3d517e0,
                 0x7b9b60, 0x7b9b3b, 0x3d52310, 0x7bb503, 0x459f78, 0x41a0380,
                 0x43bd550, 0x43bd910]),
    0x2c6d580: (0x2ce9400, 0x60cf83, 0x223c800, 0x223cd0b,
                [0x25e7540, 0x25e7c10, 0x25e9f10, 0x25eab50, 0x459f78, 0x226cf70, 0x231e050]),
    0x3c301c0: (0x3d2ebe0, 0x7ba580, 0x417ad70, 0x417b27b,
                [0x3d4f9a0, 0x3d50540, 0x3d51450, 0x3d52310, 0x459f78, 0x419a5c0, 0x43bd910]),
}
DIRECT = ['write_map_len', 'write_array_len', 'g', 'write_str', 'write_uint',
          't', 'write_str', 'write_uint', 'b', 'write_str', 'convert',
          'T', 'write_str', 'Time', 'send_time', 'finish_grow', 'convert', 'do_reserve_and_handle']
BUFFER = ['write_map_len', 'write_array_len', 'write_uint', 'write_uint', 'convert',
          'Time', 'send_time'] + ['do_reserve_and_handle'] * 9


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · ABCI user EVM state row writers', '', 'Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'The bounded question is whether four unassigned S3 ledger entries are the', 'two writer variants of one first-party state row. Base 6cd3e447ba.', '', '## Evidence', '', 'All coordinates are ELF VAs with exclusive ends. The code file offset is', 'VA − 0x1000. The key bytes use the first load segment, file offset equal to VA.', 'Each field wrapper loads 17 bytes of `user_to_evm_state` and calls a sequence', 'writer. The two paths in that writer call different instances of the same', 'row serializer. The table gives the immediate call site within the sequence.', '', '| Field → sequence | Row call | Row FDE | Raw equal | Outside RELA |', '|---|---|---|---:|---:|', '| 0x2ce9400 → 0x223c800 | 0x223cb82 | 0x2c6d280–0x2c6d57f | 695/767 | 695/695 |', '| 0x3d2ebe0 → 0x417ad70 | 0x417b0f2 | 0x3c2fec0–0x3c301bf | 708/767 | 695/695 |', '| 0x2ce9400 → 0x223c800 | 0x223cd0b | 0x2c6d580–0x2c6d958 | 920/984 | 920/920 |', '| 0x3d2ebe0 → 0x417ad70 | 0x417b27b | 0x3c301c0–0x3c30598 | 935/984 | 920/920 |', '', 'The first wrapper loads the key at 0x60cf83, the second at 0x7ba580.', 'Both field wrappers already belong to ABCI. The row has application-specific', 'default filters and field order. This agrees with the separate', '[slot 34 projection](../RE-009-node115-rmp-user-evm-state-root/README.md)', 'at 0x55fd910, outside this lane. No sequence, wrapper or third copy is claimed.', '', 'Two words at +0 and +8 contribute to the field count when nonzero. The', 'byte at +28 contributes when true. The three dwords at +16, +20 and +24', 'are compared with (0xf6401a, 0, 0). Only a difference includes the last', 'field. The map path emits keys g, t, b, T in that order. The array path', 'omits keys and uses the same count. At writer offset +11 the direct version', 'tests named mode, calls write_str for keys and handles allocation failure', 'when writing true. The buffered version tests +27, emits fixstr(1) and', 'the key inline and has nine reserve call sites. Both pass the four bytes', '`Time` at 0x459f78 to a newtype writer. The marker conversion receives', "0xc3 on the true path. The rebuilt conversion equals each target's 78 bytes.", '', '## Implementation and comparison', '', '[rows.rs](rows.rs) models the fields as two u64s, a bool and a chrono', 'NaiveDateTime newtype defaulting to the Unix epoch. These types and the', 'semantic interpretation of the defaults are inferences. The other roots', 'keep both writer modes and dynamic newtype names reachable during ThinLTO.', 'Two independent builds produced identical [object code](bodies.bin).', 'The stock rmp 0.8.14 control produced 735 and 969 bytes. In the isolated', 'build a temporary copy outlines the generic conversion, forces inlining', 'of its underlying to_u8 and allows string lengths to use to_u8 directly,', 'preserving the InvalidMarkerWrite error mapping. This isolates the observed', 'call boundaries while folding constant fixstr tags. The original dependency', 'source and optimization settings remain unknown.', '', 'Four disjoint targets, 3,502 bytes, 3,258 raw-equal bytes, 3,230/3,230', 'equal outside relocations. Four qualified bodies, zero raw-equal, zero', 'unmatched in the isolated selection. Two distinct compiler STT_FUNCs', 'occupy 1,751 bytes once in the archive. Each placement has its own', '[record](comparison.json) with raw differences, hashes, xrefs, symbol', 'bindings and FDE bytes. Only four-byte compiler RELA fields with addend', '−4 are masked. Each direct writer has 13 PLT32 calls and five PC32 data', 'references, each buffered writer 15 and one. The checker decodes all 68', 'destinations, verifies literal bytes on both sides, checks the marker body', 'and distinguishes the time paths by their downstream calls. Swapping twin', 'bindings, shifting a start, truncating a body or flipping bit zero separately', 'at each byte including every relocation must fail. CFI matches after the', '12-byte record prefix. No LSDA occurs. Replay ignores only the compiler', 'CIE back-pointer and symbol disambiguators including anonymous constant', 'hashes. The original metadata is retained.', '', 'The map and array length writers and reserve helpers also match outside', 'their own relocation fields as controls. Their transitive bindings remain', 'open. The time probes measure 189 vs 172 bytes, the growth helper 382 vs', '233. String and integer writer sizes differ as detailed in the records.', 'No helper credit, full unwind graph, vtable, original data layout, runtime', 'equivalence or gate change is claimed. Next compare the 172-byte Time', 'adapters and their distinct collect_str targets.', '', '## Replay', '', 'From repository root on Linux x86-64 with Rust/Cargo 1.95.0 (rustc 59807616e,', 'LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.', 'The build uses the locked RE-006 orderbook-twap-writers harness offline,', 'four jobs, opt-level 3, checked overflow, ThinLTO and 16 codegen units.', 'Use fresh directories one level below work. The final Rust probe saves', 'objects with a no-op linker. No captured program or probe is executed.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-user-evm-rows', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/i14first work/i14second; do', '    bash "$p/build.sh" "$d"', '    python3 "$p/check.py" "$d"', 'done', '# To register or regenerate after reviewing the bindings', 'python3 "$p/check.py" work/i14first --register', 'make catalogue', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['152bc648f4c1b1947a4ad252939ae491153d6becfaa4b365cf5225ded7c7d6ae  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'bfb538bfb08f3ce530265ad9faf1e0ab2ed4607d642f6e3460df935a09693239  build.sh', '788c224f9be9e8ebc6d77496888d39ac75b29027979fc1223f96980013b93ebe  rows.rs', '7985c23f67cfa4646e1760b424320e50d05d46f652d6ecf6d2f7bb0d361c0384  bodies.bin', 'd983ccd5cf7cd9f8781bf8b52eba9e0895da2e13a0f66faf9db080b362fe5c77  comparison.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def literal(obj, name):
    section = obj.get_section_by_name(name)
    if section:
        return section.data()
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    start = sym['st_value']
    return obj.get_section(sym['st_shndx']).data()[start:start+sym['st_size']]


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
    source = list(functions(root/'isolated'))
    control = sorted(s['st_size'] for _, s in functions(root/'stock') if 'opt..Timed' in s.name)
    assert control == [3, 735, 969]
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
    for va, (wrapper, key, caller, site, edges) in CASES.items():
        direct = site == caller+0x382
        n = 767 if direct else 984
        names = DIRECT if direct else BUFFER
        dests = dict(zip(dict.fromkeys(names), edges, strict=True))
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n
        pair, = [x for x in source if 'opt..Timed' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        if body not in blob:
            blob += body
        target = code(va)
        outer = decode(wrapper)
        load = outer[wrapper+30]
        assert load.mnemonic == 'lea' and load.address+load.size+load.disp == key
        assert outer[wrapper+37].op_str == 'edx, 0x11'
        assert list(elf.address_offsets(key, 17)) == [key]
        assert data[key:key+17] == b'user_to_evm_state'
        chain = [call(outer, wrapper+269, caller), call(decode(caller), site, va)]
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = dests[name]
            symbol = ref['symbol']
            assert ref['addend'] == -4
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('g', 't', 'b', 'T', 'Time'):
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
            if len(src) == len(dst) and name != 'convert':
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                assert ctrl['comparison']['relocation_qualified']
            if name == 'convert':
                assert len(src) == 78 and src == dst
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
        records.append(dict(start=va, end=va+n, key=key, key_load=load.bytes.hex(), caller_chain=chain,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=blob.index(body),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    assert len(blob) == 1751
    for i, r in enumerate(records):
        a = r['start']
        off = r['source_offset']
        assert not good(a, blob[off:off+len(code(a))], code(a), records[i ^ 1]['relocations'])
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    vendor = Path('src/node115-db/vendor/rmp-0.8.14/src')
    touched = [Path(x) for x in ('marker.rs', 'encode/mod.rs', 'encode/str.rs')]
    files = [P/'build.sh', P/'rows.rs', JSON, STAR,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs')),
             *(vendor/f for f in touched)]
    return dict(target_sha256=SHA, records=records, stock_lengths=control,
                isolated={str(f): digest((root/'isolated/rmp/src'/f).read_bytes()) for f in touched},
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-user-evm-rows-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI user_to_evm_state row g t b T MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0 with outlined marker conversion',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-abci.json')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})



def stable(doc):
    # Keep raw object metadata in the packet. Rust symbol disambiguators and
    # the compiler FDE's backward CIE pointer can change with the build path.
    def visit(item):
        if isinstance(item, dict):
            for k, v in item.items():
                if k == 'symbol':
                    v = re.sub(r'Lanon[.][0-9a-f]{32}[.]', 'Lanon.', v)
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
