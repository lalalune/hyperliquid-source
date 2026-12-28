import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
STAR = P.parent/'RE-001-node115-residual-star-collect'
shared = runpy.run_path(str(STAR/'check.py'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))

BASE = P.parent
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
js = runpy.run_path(str(JSON))
VA = 0x38c3e70
EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
LITERALS = {0x452020: EMPTY[16:], 0x4537f0: EMPTY[:16], 0x7a03fb: b'b', 0x7a0454: b'n', 0x7a145c: b'c'}
KEY = ('write_str', 0x41c6110)
EDGES = [('.LCPI', 0x452020), ('.LCPI', 0x4537f0),
         ('write_map_len', 0x3d4f6d0), ('write_array_len', 0x3d50270),
         ('.Lanon', 0x7a03fb), KEY, ('ruint', 0x43c43a0),
         ('.Lanon', 0x7a0454), KEY, ('write_uint', 0x3d517e0),
         ('.Lanon', 0x7a145c), KEY, ('alloy_primitives', 0x3d3fa20)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | Compact account MessagePack writer at 0x38c3e70', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Empty-attribution S3 FDE 0xe33934, [0x38c3e70,0x38c40e7), source base', '23bcf665fa. Which fields contribute to the length and payload?', '', '## Observed', '', 'The FDE starting at 0x3d49a60 has calls at 0x3d49e4c and 0x3d49f71.', 'Both pass r12 in rsi and rsp+0xa8 in rdx. The dwords at rsp+0xb0 are', '0x400 and 0x1000400. The callee tests byte +11 of this serializer and', 'chooses write_array_len (0x3d50270) or write_map_len (0x3d4f6d0).', 'Each length includes one count for each of the following conditions.', 'Named mode also emits the indicated single byte via 0x41c6110.', '', '| Key and VA | Non-default condition | Payload helper |', '| --- | --- | --- |', '| b 0x7a03fb | 32 bytes at +0 differ from zero | 0x43c43a0 |', '| n 0x7a0454 | qword at +64 differs from zero | 0x3d517e0 |', '| c 0x7a145c | 32 bytes at +32 differ from the empty hash | 0x3d3fa20 |', '', 'The first pass compares the hash halves with the 16 bytes at 0x4537f0', 'and 0x452020. Their concatenation equals the Ethereum empty code hash', '`c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.', 'The second pass repeats the predicates while emitting the fields.', 'The two vector comparisons at 0x38c3ed3 and 0x38c3edb have four-byte', 'RIP displacements. The check uses the encoded offset to instruction end', 'and resolves the operands because Capstone reports disp_size 2 here.', '', '## Interpretation and controls', '', 'The key order, U256 serializer, integer writer, fixed 32-byte output and', 'empty code hash support EVM balance, nonce and code hash. The layout also', 'agrees with the [database probe](../RE-011-node115-evm-identity-batch-8/harness/src/lib.rs).', 'Names, exact struct type, surrounding database schema and original predicate', 'definitions remain inferred. The model uses a generic comparison against', 'Default for balance and nonce. In the same harness, a type-specific zero', 'predicate with U256::ZERO, U256::default(), limb comparison, is_zero or', 'little-endian bytes produced 622 bytes. The compiler did not emit the', 'two zeroed local buffers seen in the node.', '', 'The registered Rust 1.95.0 ThinLTO symbol is 631 bytes. Two clean builds', 'agree. [bodies.bin](bodies.bin) retains the compiler bytes.', '[comparison.json](comparison.json) records raw differences, call sites,', 'operands, helper controls, hashes and FDEs. Raw agreement is 587/631.', 'All 579 bytes outside five PC32 and eight PLT32 fields agree. Each', 'field is four bytes with addend -4 and a checked destination. All five', 'data slices are checked against the object. A one-byte truncation,', 'shifted start and one-bit mutation at each offset must fail. The full', 'CFI program agrees including padding. FDE placement differs. No LSDA.', '', 'Both 713-byte length helpers agree outside their own relocation fields.', 'The other helper lengths (source/target) are 1184/1270 for keys, 330/283', 'for U256, 658/626 for the unsigned integer and 299/285 for the hash.', 'No helper or caller is registered here. Their identity, further edges,', 'data placement, runtime behavior and full EVM acceptance remain open.', '', '## Replay', '', 'The build uses the existing locked RE-011 block writer harness in a fresh', 'work folder. The only changes to the copy are the added model and root.', 'Use Linux x86-64, Python 3, Capstone and pyelftools. No executable is run.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-evm-account', 'cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-011-node115-evm-block-writers/harness/Cargo.toml', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'bash "$p/build.sh" work/i12balances', 'python3 "$p/check.py" work/i12balances', 'objdump -d -Mintel --start-address=0x38c3e70 --stop-address=0x38c40e7 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x3d49a60 --stop-address=0x3d4a1e5 artifacts/node/115/hl-node', '```', '', 'Registration used `python3 "$p/check.py" work/i12balances --register`', 'and `make catalogue`. Only the EVM shard owns this window.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['cf69d27171558b89237861d113832a2e318a86f1e6e23dc88ac9289143e6c9ed  README.md', 'fa2ac4c7324388d7e26c5150fbaa881f992047119b8478ee9b88559c7745207a  bodies.bin', '333a15452c6009b5c5eea45adb96ce4702b361ad7e98efe65d4d1b6e91e5263f  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'a9bb9e9bbf64d3ae75a92aa6aebf17ea7871a172b02b2c29d15a176f4d9d8aaa  comparison.json', '2141facf0c72458915b0c2b17585aefcea7f99a732515c34018bcc7ab075f40c  account.rs']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def measure(folder, data, frames):
    source = []
    for f in sorted((folder/'target/release/deps').glob('evm_ser_bin-*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    pair, = [pair for pair in source if 'CompactAccount' in pair[1].name and '9serialize' in pair[1].name]
    obj, sym = pair
    body, refs = shared['extract'](*pair)
    target = data[VA-4096:frames[VA]['end']-4096]
    assert len(body) == len(target) == 631
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    assert max(ops) == VA+631
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    controls = {}
    for r, ref, (name, dest) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        kind = 2 if dest in LITERALS else 4
        assert (ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic in ('lea', 'pcmpeqb') and op.size - op.disp_offset == 4
            assert 'rip' in op.op_str and op.address + op.size + op.disp == dest
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            lit = obj.get_section(s['st_shndx']).data()
            n = len(LITERALS[dest])
            assert lit[s['st_value']:s['st_value']+n] == data[dest:dest+n] == LITERALS[dest]
            ref['literal_hex'] = LITERALS[dest].hex()
        else:
            assert op.bytes[:1] == b'\xe8'
            if hex(dest) not in controls:
                helper, = [x for x in source if x[1].name == ref['symbol']]
                src, rows = shared['extract'](*helper)
                dst = data[dest-4096:frames[dest]['end']-4096]
                control = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                               target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
                if len(src) == len(dst):
                    control.update(relocations=rows, comparison=bp.compare(src, dst, rows))
                controls[hex(dest)] = control
            assert controls[hex(dest)]['symbol'] == ref['symbol']
        ref['expected'] = dest
    good = lib['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    assert not good(VA+1, body, target, refs)
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert not good(VA, body, corrupt, refs)
    rec = dict(start=VA, end=VA+631, symbol=sym.name, fde=frames[VA],
               unwind=js['cfi'](pair, data, frames[VA]), source_offset=0,
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], controls=controls), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    for addr, lit in LITERALS.items():
        assert list(elf.address_offsets(addr, len(lit))) == [addr]
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[VA]['end']
    caller = 0x3d49a60
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address: i for i in md.disasm(data[caller-4096:frames[caller]['end']-4096], caller)}
    calls = []
    for site, mode in [(0x3d49e4c, 0x400), (0x3d49f71, 0x1000400)]:
        assert (ops[site].mnemonic, ops[site].op_str) == ('call', hex(VA))
        assert ops[site-3].op_str == 'rsi, r12'
        assert ops[site-11].op_str == 'rdx, [rsp + 0xa8]'
        assert ops[site-35].op_str == f'dword ptr [rsp + 0xb0], {mode:#x}'
        calls.append(dict(site=site, flags=mode, raw=data[site-35-4096:site+5-4096].hex()))
    doc, blob = measure(root/'first', data, frames)
    assert (doc, blob) == measure(root/'repeat', data, frames)
    doc.update(caller=caller, calls=calls)
    h = BASE/'RE-011-node115-evm-block-writers/harness'
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'account.rs', JSON, STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs')))}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-evm-account-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='evm', target='node115', start=a, end=r['end'],
            label=f'Compact EVM account b n c, skip defaults ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, MessagePack account writer',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-evm.json')
    multiline = shard.read_bytes().startswith(b'{\n  "')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})
    # Preserve the existing EVM shard's indentation after the compact registry writer.
    if multiline:
        shard.write_text(json.dumps(json.loads(shard.read_bytes()), indent=2)+'\n')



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
        for f, b in files.items():
            assert f.read_bytes() == b
    print(bp.summarize([r['comparison'] for r in doc['records']]))
