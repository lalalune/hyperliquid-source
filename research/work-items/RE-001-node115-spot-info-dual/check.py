"""Compare SpotInfo in two encodings without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, cfi, stable = (util[k] for k in ("shared", "cfi", "stable"))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
pretty = runpy.run_path(str(util['JSON']))
SPOT = 0x5a27a60
PACK = 0x5a27d20
GROW = (4, 'do_reserve_and_handle', 0x5963a10)
KEY = (4, 'serialize_key', 0x510d230)
EDGES = [(2, 'tokens', 0x93a900), (4, '5field', 0x509ffa0),
         (2, 'deploy_time', 0x93a2ed), KEY, (4, 'collect_str', 0x4fcd720),
         (9, 'memcpy', 0x64df508), GROW, (9, 'Error6syntax', 0x64e0b08), GROW,
         (2, 'internal error: entered unreachable code', 0x91c251),
         (2, 'location', 0x64a1eb8), (9, 'panicking5panic', 0x64df730)] + [GROW]*3 + [
         (2, 'location', 0x64bab28), (9, 'panic_const_add_overflow', 0x64df520),
         (2, 'location', 0x64bab10), (9, 'panic_const_sub_overflow', 0x64df848)]
LOCATIONS = {0x64a1eb8: (664, 42), 0x64bab28: (2022, 9), 0x64bab10: (2032, 9)}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · SpotInfo writers under two SpotMeta parents', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 669267a1a0. Static analysis only. Two empty-attribution', 'rows in S3. All addresses are node ELF VAs with exclusive ends.', '', '## Evidence and allocation', '', '* Assets [0x5a27a60, 0x5a27d15). The registered assets SpotMeta', '  writer 0x5a28080 loads spot_infos at 0x5a280d1 and calls', '  0x50864d0 at 0x5a280e3. The element call is 0x508666f.', '  The writer passes tokens to 0x509ffa0 and deploy_time to', '  0x510d230, then adds 16 to the record pointer at 0x5a27b03.', '  The tokens helper calls decimal conversion 0x4dfe400 twice.', '* ABCI [0x5a27d20, 0x5a27f24). The registered ABCI SpotMeta', '  writer 0x5a28380 loads the same ten-byte key at 0x5a28401 and', '  calls 0x52dba50 at 0x5a2842a. Its element call is 0x52dbc7b.', '  In named mode the immediate stores spell tokens and deploy_time.', '  The first call passes SideMap and the record base. The second', '  passes Time and the address 16 bytes later. At 0x52f9940 and', '  0x52f9959 the SideMap adapter loads words at +0 and +8 for', '  0x5320d20, followed by the tuple end at 0x52f997b.', '', 'This supports a pair of machine-word indices and a time wrapper.', 'Allocation follows each parent. The defining module and exact', 'Rust names remain inferred. Text file offsets equal VA minus 0x1000.', '', '## Reproduce', '', 'From the repository root, Linux x86-64, Rust 1.95.0, Python 3.12.3,', 'Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.', '', '```sh', 'p=research/work-items/RE-001-node115-spot-info-dual', 'for out in work/spot-a work/spot-b; do', '    bash "$p"/build.sh "$out"', '    python3 "$p"/check.py "$out"', 'done', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x5a27a60 --stop-address=0x5a27f24 artifacts/node/115/hl-node', '```', '', 'The probe combines the [separate first field](../RE-001-node115-residual-pretty-pairs/)', 'and [dynamic newtype root](../RE-001-node115-residual-spot-infos/)', 'from the earlier RE-001 studies. [replies.rs](replies.rs) uses', 'one model in two builds. JSON holds the first field out of line.', 'MessagePack allows it to inline. [build.sh](build.sh) uses the locked', 'RE-006 orderbook TWAP harness and a scratch copy of rmp-serde 1.3.0', 'with inline(never) on serialize_newtype_struct and the tuple element', 'and end methods to model the observed calls. These are probe choices.', 'The other build gives 748 bytes for JSON and 362 for MessagePack.', 'Wrapping each index separately also produced a 373-byte adapter', 'passing pointers instead of the two direct word loads.', '', '## Comparison', '', 'Two independent builds agree on [object bytes](bodies.bin).', '[check.py](check.py) extends the earlier comparators to check both', 'caller chains, three serde_json panic locations, GOT slots, all', 'literal values and all displacement destinations here. The [raw', 'records](comparison.json) retain the initial symbol names. Replay', 'allows compiler symbol hash suffixes, anonymous object hashes and', 'the object CIE distance to vary. FDE bytes after the 12-byte prefix', 'agree with no padding adjustment. Neither writer has an LSDA.', '', '| Writer | Size | Raw equal | Four-byte RELA fields | Outside fields |', '| --- | ---: | ---: | ---: | ---: |', '| Pretty JSON | 693 | 625 | 19 | 617/617 |', '| MessagePack | 516 | 480 | 9 | 480/480 |', '', 'Two relocation-qualified windows, zero raw-equal. Shifted starts,', 'one-byte truncations and low-bit mutations at every position fail.', 'The unplaced shapes recur in the earlier packets. Neither previous', 'placement is counted here. These builds have their own object', 'references and each is compared only at its own FDE. Initial capture', 'uses --record, registration uses --register. See [output](offline.log).', '', '## Remaining gaps', '', 'The reserve, JSON key and Time helpers match outside relocations.', 'The first JSON field is 264 versus 1,143 bytes and collect_str is', '306 versus 316. SideMap has equal length 370, but only 317/338', 'bytes agree outside object relocations. Stores on the extension', 'error path move relative to the literal load, so even the literal', 'relocation site differs. No credit for these helpers, secondary', 'data, complete unwind or linked placement. No gate requested.', "Next resolve the first JSON field's two integer conversions and", 'the SideMap error ordering.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['d9d72037345ff5197f18dc0efafa039b42c825b3f65741de7e537beab240b4d1  README.md', '075d6dc6cf5496edc37c0803a10d9b4e93abe3c19f4e02219f9a1d5574d689e5  build.sh', 'a224d99245f4c494962e4736ab62b5b07899fcafbe3d65cf3b6c0c790057a0ee  replies.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '9be700bca1507a904e136b54f7478ff4bb1986a797635f401d68e92a79fcc5bd  bodies.bin', '0c43c543426e872be097d0461fd90fcfa6e611c59093b955d87bfc942623a13b  comparison.json', 'cc5000f232ce724992fdc8e2adf0f6237f7e84b760dfa5c9a62f11a21c61da93  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def objects(folder):
    for path in sorted(folder.glob('replies.replies*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield obj, sym


def compare_one(root, va):
    if va == SPOT:
        edges, locations = EDGES, LOCATIONS
        folder, length = root/'json', 693
        parent, load, site, seq, nested = 0x5a28080, 0x5a280d1, 0x5a280e3, 0x50864d0, 0x508666f
    else:
        assert va == PACK
        edges = [(2, 'SideMap', 0x91b3d1), (4, 'serialize_newtype_struct', 0x52f98b0),
                 (2, 'Time', 0x459f78), (4, 'serialize_newtype_struct', 0x52f9680)] + [GROW]*5
        locations = {}
        folder, length = root/'msgpack', 516
        parent, load, site, seq, nested = 0x5a28380, 0x5a28401, 0x5a2842a, 0x52dba50, 0x52dbc7b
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

    source = list(objects(folder))
    pair, = [x for x in source if 'replies..SpotInfo' in x[1].name and x[1]['st_size'] == length]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    assert not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)
    target = code(va)
    outer = decode(parent)
    callers = [key(outer[load], 0x93a21a, 'spot_infos'), edge(outer[site], 'call', seq),
               edge(decode(seq)[nested], 'call', va)]
    ins = decode(va)
    if va == PACK:
        assert bytes(ins[va+108].bytes[-2:]) == b'ns'
        assert bytes(ins[va+115].bytes[-4:]) == b'toke'
        assert bytes(ins[va+230].bytes[-8:]) == b'deploy_t'
        assert bytes(ins[va+244].bytes[-4:]) == b'time'
        assert ins[va+175].op_str == 'r14, 0x10'
        callers.extend([edge(decode(0x52f98b0)[i], 'call', 0x5320d20)
                        for i in (0x52f994d, 0x52f9967)])
    else:
        assert ins[0x5a27b03].op_str == 'rbx, 0x10'
        callers.extend([edge(decode(0x509ffa0)[i], 'call', 0x4dfe400)
                        for i in (0x50a00c0, 0x50a01b3)])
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
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob('replies.*.rcgu.o')]
    helpers = {}
    for ref, (kind, name, dest) in zip(refs, edges, strict=True):
        assert (ref['type'], ref['addend']) == (kind, -4)
        ref['expected'] = dest
        sym = ref['symbol']
        op, = [i for i in ins.values() if i.address+i.size == va+ref['offset']+4]
        if kind == 2:
            assert op.mnemonic == 'lea'
            if va == PACK:
                key(op, dest, name)
                assert util["literal"](pair[0], sym) == name.encode()
                continue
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
            assert helpers.setdefault(hex(dest), info) == info
    if va == PACK:
        assert helpers['0x52f9680']['comparison']['relocation_qualified']
        assert helpers['0x52f98b0']['comparison']['equal_non_relocation_bytes'] == 317
    else:
        assert helpers['0x510d230']['comparison']['relocation_qualified']
    assert helpers['0x5963a10']['comparison']['relocation_qualified']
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
    return records[0], body


def check(root):
    first, a = compare_one(root, SPOT)
    second, b = compare_one(root, PACK)
    assert first['symbol'] != second['symbol'] and a != b
    second['source_offset'] = len(a)
    records = [first, second]
    return dict(target_sha256=SHA, records=records), a+b


def normalize(doc):
    for row in doc['records']:
        helpers = row['helpers'].values()
        nested = [ref for h in helpers for ref in h.get('relocations', [])]
        for item in [row, *row['relocations'], *helpers, *nested]:
            item['symbol'] = re.sub(r'anon[.][0-9a-f]{32}[.]', 'anon.', item['symbol'])
            item['symbol'] = re.sub(r'[.]llvm[.][0-9]+$', '', item['symbol'])
    return stable(doc)


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-spot-info-dual-{a:x}'
        component, label = ('assets', 'SpotInfo pretty JSON') if a == SPOT else (
            'abci', 'SpotInfo MessagePack')
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component=component, target='node115', start=a, end=r['end'],
            label=f'{label} serializer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde_json 1.0.154 and rmp-serde 1.3.0 with outlined tuple methods',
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
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--register', action='store_true')
    mode.add_argument('--record', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.record:
        for path, data in files.items():
            path.write_bytes(data)
    elif args.register:
        assert (P/'bodies.bin').read_bytes() == blob
        assert json.loads((P/'comparison.json').read_bytes()) == doc
        register(doc, files)
    else:
        assert (P/'bodies.bin').read_bytes() == blob
        assert normalize(json.loads((P/'comparison.json').read_bytes())) == normalize(doc)
    print(bp.summarize([r['comparison'] for r in doc['records']]))
