import argparse
import io
import struct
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
VA = 0x38c3aa0
SLOTS = {a: js['SLOTS'][a] for a in (0x64df508, 0x64df520)}
SLOTS.update({0x64df498: (8, 0x141e264, ''), 0x64e13d8: (8, 0x946dcc, ''),
              0x64e13e0: (8, 0x946ecc, '')})
HELPERS = {'handle_error': 0x64df498, 'finish_grow': 0x43bd550,
           'ESCAPE': 0x64e13d8, 'HEX_DIGITS': 0x64e13e0, 'memcpy': 0x64df508,
           'do_reserve_and_handle': 0x43bd910}
LOCATIONS = {0x646ed90: (2022, 9)}
COPY = (9, 'memcpy', 0x64df508)
RESERVE = js['RESERVE']
ESCAPE = (4, 'format_escaped_str_contents', 0x46708b0)
EDGES = ([COPY, RESERVE, (2, '.Lanon', 0x7a0323), ESCAPE, COPY] + [RESERVE]*10 +
         [(2, '.Lanon', 0x646ed90), (9, 'panic_const_add_overflow', 0x64df520)])


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | What does the evm_db marker at 0x38c3aa0 write?', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Empty attribution in the S3 residual ledger. One EVM FDE at 0xe338e8,', '[0x38c3aa0,0x38c3e6e). Source base 23bcf665fa.', '', '## Evidence and interpretation', '', 'The [EvmState comparison](../RE-011-evm-state-json-4344cf0/README.md)', 'left the marker open. The caller at 0x4344cf0 references `evm_db` at', '0x7caadd and calls 0x4713ba0. At 0x4344d94 it passes rsp+7 and then the', 'serializer to the call at 0x4344d9c. Success continues to `block_hashes`', 'at 0x7caae3 and the entry call at 0x4344dc3. The checker retains this', 'caller sequence and resolves each key and call separately.', '', 'Inside the marker, the indentation depth at +24 increases and the flag at', '+32 clears. The two quote writes at 0x38c3b8f and 0x38c3bc4 surround a', 'call to 0x46708b0 with the seven bytes `NoEvmDb` at 0x7a0323. The next', 'separator is 3a 20. The depth overflow path refers to 0x646ed90 with', 'serde_json/src/ser.rs line 2022 column 9. The compiled location has the', 'vendored path and the same coordinates. The paths differ.', '', 'The Rust model derives Serialize for an empty struct variant. This matches', 'a pretty JSON object with one key `NoEvmDb` and an empty object as its', 'value. A unit variant would serialize as a string. The caller and key', 'support EVM ownership. The original enum, its other variants, the exact', 'receiver type and runtime database configuration remain unknown.', '', '## Comparison', '', 'Two clean builds use the locked [writer harness](../RE-006-node115-orderbook-twap-writers/harness)', 'with its existing dependencies, replacing the driver only in work/. Taking', 'the address of collect_str keeps the escaped contents routine shared.', 'In exploratory builds using the RE-011 manual variant writer with no', 'receiver black box, retaining only the marker and wide reserve gave 869', 'bytes at 16 CGUs and 1,222 at one CGU. With collect_str at 16 CGUs that', 'writer gave 974. The registered build uses the derived implementation.', '', '[bodies.bin](bodies.bin) contains the entire unmodified 974-byte STT_FUNC.', '[comparison.json](comparison.json) records both hashes, all raw differences,', 'relocation offsets and destinations, FDEs, caller context and helper', 'controls. Raw agreement is 919/974. The only exclusions are 17 four-byte', 'RELA fields with addend -4 (PC32, GOTPCREL, PLT32). All 906 remaining', 'bytes agree. Each destination must also resolve correctly. The checker', 'rejects a shifted address, a truncated target and a one-bit mutation at', 'each byte. The CFI program agrees including padding. FDE placement differs.', 'There is no LSDA for this extent.', '', 'The 142-byte reserve at 0x43bd910 and 552-byte escaping helper at 0x46708b0', 'agree on 130/130 and 512/512 bytes outside relocations. The helper edges', 'are checked independently. The escape table at 0x946dcc and hexadecimal', 'digits at 0x946ecc match all 256 and 16 object bytes via their dynamic', 'slots. No additional windows for the helpers, data or caller. The remaining', 'allocator graph, imports, paths, global placement, raw identity and full', 'component acceptance stay open.', '', '## Reproduce', '', 'From the repository root, use a fresh work folder two levels below the', 'root for each pass as shown. The script runs cargo +1.95.0 offline with', 'the locked release profile, ThinLTO, 16 CGUs, overflow checks and four', 'jobs. The compiler can warn that the probe never constructs the variant.', 'No compiled executable is run. The checker requires Python 3, Capstone', 'and pyelftools.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-evm-empty', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'bash "$p/build.sh" work/i12empty', 'python3 "$p/check.py" work/i12empty', 'objdump -d -Mintel --start-address=0x38c3aa0 --stop-address=0x38c3e6e artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x4344cf0 --stop-address=0x4344dc8 artifacts/node/115/hl-node', '```', '', 'Registration used `python3 "$p/check.py" work/i12empty --register` and', '`make catalogue` with the fp-evm shard. The checker rejects overlaps', 'with any different registered window.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['d66ac00b1175d2916c01c413a0b02e6151d7722252b5cbb97e21ac7505b20f7a  README.md', '456fcd38652171934c915053cff445dbddaba7670810ab14010a3f23d8363cc4  bodies.bin', '6612b908da5136b5d19ad994a9a8697f3426c93a75e4267b59cc6cc96e3c3a11  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '31c2c388350b7f899c3bade0e790a86a435dc90f4f1de9b6895e1aa2afa74bbb  comparison.json', 'bde4ebd6c2358cf73684e455cd094e99b21f7ac57fda3753ca2a7ccf3308d88c  empty.rs']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def measure(folder, data, frames):
    tables = {}
    for f in (folder/'target/release/deps').glob('named-*.serde_json*.rcgu.o'):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            for tag, size in [('ESCAPE', 256), ('HEX_DIGITS', 16)]:
                if tag in s.name and s['st_size'] == size:
                    addr = SLOTS[HELPERS[tag]][1]
                    pos = s['st_value']
                    contents = e.get_section(s['st_shndx']).data()[pos:pos+size]
                    assert contents == data[addr:addr+size]
                    tables[tag] = dict(start=addr, size=size, sha256=digest(contents))
    assert len(tables) == 2
    source = []
    for f in sorted((folder/'target/release/deps').glob('named-*.named.*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    pair, = [pair for pair in source if 'EvmDbSerde' in pair[1].name and '9serialize' in pair[1].name]
    obj, sym = pair
    body, refs = shared['extract'](*pair)
    target = data[VA-4096:frames[VA]['end']-4096]
    assert len(body) == len(target) == 974
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    assert max(ops) == VA+974
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    controls = []
    for r, ref, (kind, name, dest) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        assert (ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic == 'lea' and op.disp_size == 4
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            if dest in LOCATIONS:
                sec = obj.get_section(s['st_shndx'])
                assert s['st_value'] == 0
                ptr, size, line, col = struct.unpack('<QQII', sec.data())
                assert ptr == 0 and (line, col) == LOCATIONS[dest]
                loc = obj.get_section_by_name('.rela'+sec.name)
                row, = loc.iter_relocations()
                assert (row['r_offset'], row['r_info_type'], row['r_addend']) == (0, 1, 0)
                path = obj.get_section(loc['sh_link']).get_symbol(row['r_info_sym'])
                start = path['st_value']
                name = obj.get_section(path['st_shndx']).data()[start:start+size]
                assert name.endswith(b'serde_json-1.0.154/src/ser.rs')
            else:
                lit = obj.get_section(s['st_shndx']).data()
                assert lit[s['st_value']:s['st_value']+7] == data[dest:dest+7] == b'NoEvmDb'
        elif kind == 4:
            assert op.bytes[:1] == b'\xe8'
            if dest not in [c['start'] for c in controls]:
                helper, = [x for x in source if x[1].name == ref['symbol']]
                src, rows = shared['extract'](*helper)
                dst = data[dest-4096:frames[dest]['end']-4096]
                control = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                               target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
                for row in rows:
                    slot, = [addr for key, addr in HELPERS.items() if key in row['symbol']]
                    assert (row['type'], row['addend']) == (9 if slot in SLOTS else 4, -4)
                    row['expected'] = slot
                assert lib['qualified'](dest, src, dst, rows)
                control.update(relocations=rows, comparison=bp.compare(src, dst, rows))
                controls.append(control)
        elif dest == COPY[2]:
            assert op.mnemonic == 'mov' and op.disp_size == 4
        else:
            assert op.bytes[:2] == b'\xff\x15'
        ref['expected'] = dest
    good = lib['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    assert not good(VA+1, body, target, refs)
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert not good(VA, body, corrupt, refs)
    rec = dict(start=VA, end=VA+974, symbol=sym.name, fde=frames[VA],
               unwind=js['cfi'](pair, data, frames[VA]), source_offset=0,
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], controls=controls, tables=tables), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    slots = {}
    for r in rela.iter_relocations():
        addr = r['r_offset']
        if addr in SLOTS or addr in LOCATIONS:
            assert addr not in slots
            slots[addr] = (r['r_info_type'], r['r_addend'],
                           elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name)
    assert slots == {**SLOTS, **{a: (8, 0x449ad3, '') for a in LOCATIONS}}
    for addr, coord in LOCATIONS.items():
        pos, = elf.address_offsets(addr, 24)
        _, n, line, col = struct.unpack_from('<QQII', data, pos)
        assert (n, line, col) == (59, *coord)
        assert data[0x449ad3:0x449ad3+n].endswith(b'/serde_json/src/ser.rs')
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[VA]['end']
    caller = 0x4344cf0
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address: i for i in md.disasm(data[caller-4096:frames[caller]['end']-4096], caller)}
    for addr, dest, key in [(0x4344d45, 0x7caadd, b'evm_db'), (0x4344daf, 0x7caae3, b'block_hashes')]:
        op = ops[addr]
        assert op.mnemonic == 'lea' and addr+op.size+op.disp == dest
        assert data[dest:dest+len(key)] == key
    for addr, dest in [(0x4344d56, 0x4713ba0), (0x4344d9c, VA), (0x4344dc3, 0x4659060)]:
        assert (ops[addr].mnemonic, ops[addr].op_str) == ('call', hex(dest))
    assert ops[0x4344d94].op_str == 'rdi, [rsp + 7]'
    doc, blob = measure(root/'first', data, frames)
    assert (doc, blob) == measure(root/'repeat', data, frames)
    doc.update(slots={hex(a): v for a, v in slots.items()}, caller=caller, site=0x4344d9c,
               caller_hex=data[0x4344d45-4096:0x4344dc8-4096].hex())
    h = js['TWAP']/'harness'
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'empty.rs', JSON, STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       h/'Cargo.toml', h/'Cargo.lock', *sorted((h/'src').glob('*.rs')))}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-evm-empty-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='evm', target='node115', start=a, end=r['end'],
            label=f'NoEvmDb empty struct variant, pretty JSON ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, pretty JSON empty EVM marker',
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
