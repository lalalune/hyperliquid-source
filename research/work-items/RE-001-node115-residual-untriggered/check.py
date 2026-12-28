"""Node #115. Check the two non-unit UntriggeredOrder enum dispatchers."""
import argparse
import csv
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
lib = runpy.run_path(str(BASE/'RE-001-node115-residual-collection-drops/check.py'))
bp, digest = lib['bp'], lib['digest']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [(0x38b2dd0, 0x2f3aaa0, 0x2f3ad34, 0x30c99e0, 0x30480b0),
         (0x38b2ed0, 0x2f3b480, 0x2f3b714, 0x304a010, 0x32e8ad0)]
MEMCPY = 0x64df508
SRC = BASE/'RE-008-fam-a-order-decoders/state'


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — which order does each MessagePack tag select?', '', 'Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference bdff2bb196. Two empty-attribution snapshot-3 FDEs implement', "the derived visitor for the orderbook's UntriggeredOrder. The tag", 'assignment in the existing RE-008-fam-a-order-decoders probe is reversed', 'for these readers. This packet changes only a private build copy.', '', '## Reproduce', '', 'Run in the repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3,', 'Capstone 5.0.7 and pyelftools 0.33. Use fresh directories at the indicated', 'depth. No captured or compiled executable runs.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-untriggered', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'a=$(mktemp -d work/orderA.XXXXXXXX)', 'b=$(mktemp -d work/orderB.XXXXXXXX)', 'bash "$p/build.sh" "$a"', 'bash "$p/build.sh" "$b" original', 'python3 "$p/check.py" "$a" "$b"', 'objdump -d -Mintel --start-address=0x38b2cd0 --stop-address=0x38b2fd0 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x3328470 --stop-address=0x3328b59 artifacts/node/115/hl-node', '```', '', 'The MIT RE-008 state library is built offline and locked with four Cargo', 'jobs. Both experiments restrict the exercise function to the PerpMarket', 'and SpotMarket MessagePack instantiations. Only the enum definition', 'differs between experiments. The two ThinLTO links per library use the', 'same jem_abi, retained entry probe, checked overflow, 16 codegen units and', 'optimization level 3. The checker reads saved ELF objects. Its optional', '--register flag writes evidence and upserts the orderbook shard.', '', '## Evidence', '', 'ELF VAs below use .text file offset VA minus 0x1000. Both 710-byte callers', 'test for one map entry before the measured call. The common first callee', '0x3328470 dispatches to visit_bytes 0x38b2cd0 at 0x3328891 and 0x332891b,', 'and visit_str 0x38b2d90 at 0x3328946. The latter compares a single byte', 'with 0x73 and 0x74 and writes 0x0009 and 0x0109 respectively. Both', 'visitors reference 0x646e2d0, whose two dynamic pointers and lengths', 'resolve to s then t. Each measured reader checks byte zero for 9, then', 'selects the trailing-stop decoder when byte one equals 1. A different', 'first byte takes the error path. The successful copies span 216 and', '200 bytes respectively.', '', '| FDE, end exclusive | Caller and site | s → TriggerOrder | t → TrailingStopOrder |', '| --- | --- | --- | --- |', '| 0x38b2dd0..0x38b2ed0 | 0x2f3aaa0 at 0x2f3ad34 | 0x30480b0 | 0x30c99e0 |', '| 0x38b2ed0..0x38b2fd0 | 0x2f3b480 at 0x2f3b714 | 0x32e8ad0 | 0x304a010 |', '', 'The four payload bodies were independently compared by RE-008-fam-a-order-decoders.', 'Here each referenced any_inner specialization again agrees outside object', 'relocations. The tag reader and both byte and string handlers do too.', "The enum's concrete variants, their payloads and serde attributes determine", 'the generated dispatch. That supports orderbook ownership despite the', 'use of rmp-serde and serde_core. RE-008-alt-order-tuple-decoders identifies', 'the enclosing rows. These visitors do not establish a public action schema.', '', '## Comparison and limits', '', 'The original s TrailingStop, t Trigger declaration produces 249 bytes twice.', 'Putting Trigger first while retaining that old tag assignment reproduces', 'the dispatcher shape but contradicts the string reader. Putting Trigger', 'first with s and TrailingStop second with t reproduces both dispatchers', 'and the two tag readers. The original full harness also left unix_millis', 'unresolved at link time. The focused exercise omits that unrelated root.', '', 'Each 256-byte STT_FUNC agrees in 236 raw bytes and all 236 bytes outside', 'three PLT32 calls and two GOTPCREL memcpy operands. All addends are -4.', 'The checker resolves every operand, checks the imported memcpy slot,', "rejects the sibling's displacements and a truncated extent, and flips one", 'bit at each position in turn. CFI and length agree after excluding the', 'CIE and start references. Neither FDE has an LSDA. comparison.json records', "both builds' common result, hashes, controls and each relocation. bodies.bin", 'stores the one shared compiler body once. Two disjoint FDEs receive one', 'registration each. No helper receives credit here.', '', 'Pairing the two compiled market names with the two addresses is conventional.', 'The identical dispatcher bytes cannot distinguish them. The helper controls', 'mask only four-byte relocation fields and leave their own callees, data,', 'jump tables, vtables and unwind placement open. The callers measure 656', 'versus 710 bytes. Next compare their unit-variant and error cleanup paths.', 'No full identity or gate change.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def objects(folder):
    symbols = {}
    for obj in sorted(folder.glob('fam_a_decode_bin.*.rcgu.o')):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and 'Order' in s.name and s['st_info']['type'] == 'STT_FUNC':
                assert s.name not in symbols
                symbols[s.name] = (e, s)
    return symbols


def select(syms, *tags):
    match, = [v for k, v in syms.items() if all(t in k for t in tags)]
    return match


def extract(pair):
    e, s = pair
    sec = e.get_section(s['st_shndx'])
    assert s['st_value'] == 0 and s['st_size'] == sec.data_size
    rel = e.get_section_by_name('.rela'+sec.name)
    refs = []
    for r in rel.iter_relocations():
        sym = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        refs.append(dict(symbol=sym.name, type=r['r_info_type'],
                         offset=r['r_offset'], addend=r['r_addend']))
    return sec.data(), refs


def cfi(pair, data, frame):
    e, s = pair
    rel = e.get_section_by_name('.rela.eh_frame')
    r, = [r for r in rel.iter_relocations() if
          e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])['st_shndx'] == s['st_shndx']]
    assert (r['r_info_type'], r['r_addend']) == (2, 0)
    obj = lib['frame_record'](e.get_section_by_name('.eh_frame').data(), r['r_offset']-8)
    node = lib['frame_record'](data, frame['fde'])
    assert obj[:4] == node[:4] and obj[12:] == node[12:] and not frame.get('lsda')
    return dict(source=obj.hex(), target=node.hex())


def measure(folder, original, data, frames):
    syms, old = objects(folder), objects(original)
    records, controls = [], {}
    blob = b''

    def code(va):
        return data[va-4096:frames[va]['end']-4096]

    def call(va, site, dest):
        ins = Cs(CS_ARCH_X86, CS_MODE_64).disasm(code(va), va)
        i, = [i for i in ins if i.address == site]
        assert (i.mnemonic, i.op_str) == ('call', hex(dest))
        return i.bytes.hex()

    def control(va, pair):
        src, refs = extract(pair)
        target = code(va)
        result = dict(symbol=pair[1].name, source_length=len(src), target_length=len(target),
                      source_sha256=digest(src), target_sha256=digest(target))
        if len(src) == len(target):
            assert all(r['type'] in (2, 4, 9) for r in refs)
            mask = {j for r in refs for j in range(r['offset'], r['offset']+4)}
            result.update(fields=len(refs), raw_equal_bytes=sum(x == y for x, y in zip(src, target)),
                          unmasked=len(src)-len(mask),
                          differences=[i for i, (x, y) in enumerate(zip(src, target))
                                       if x != y and i not in mask])
            assert not result['differences']
        controls[hex(va)] = result
        return result

    for site, addr in [(0x3328891, 0x38b2cd0), (0x332891b, 0x38b2cd0), (0x3328946, 0x38b2d90)]:
        call(0x3328470, site, addr)
    for va, tag in [(0x38b2cd0, '11visit_bytes'), (0x38b2d90, '9visit_str')]:
        control(va, select(syms, 'UntriggeredOrder', tag, 'rmp_serde'))
    for va, offset in [(0x38b2cd0, 80), (0x38b2d90, 41)]:
        assert lib['destination'](va, code(va), dict(offset=offset)) == 0x646e2d0
    for index, (va, caller, site, trailing, trigger) in enumerate(CASES):
        # Both layout instantiations have the same dispatch bytes. Pair by convention.
        market = ('PerpMarket', 'SpotMarket')[index]
        tags = ('UntriggeredOrder', market, '10visit_enum', '13VariantAccess')
        pair = select(syms, *tags)
        rejected, _ = extract(select(old, *tags))
        body, refs = extract(pair)
        target = code(va)
        assert len(rejected) == 249 and len(target) == len(body) == 256
        specs = [(0x19, 'UntriggeredOrder', 0x3328470), (0x38, 'TrailingStopOrder', trailing),
                 (0xa3, '12TriggerOrder', trigger), (0xd6, 'memcpy', MEMCPY), (0xe6, 'memcpy', MEMCPY)]
        for ref, (off, tag, addr) in zip(refs, specs, strict=True):
            assert (ref['offset'], ref['addend']) == (off, -4) and tag in ref['symbol']
            assert body[off:off+4] == bytes(4)
            if addr == MEMCPY:
                assert ref['type'] == 9 and target[off-2:off] == b'\xff\x15'
            else:
                assert ref['type'] == 4 and 'any_inner' in ref['symbol']
                call(va, va+off-1, addr)
                control(addr, syms[ref['symbol']])
            ref['expected'] = addr
        good = lib['qualified']
        assert good(va, body, target, refs) and not good(va, body, target[:-1], refs)
        assert not good(va, body, code(CASES[1-index][0]), refs)
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert not good(va, body, bad, refs)
        control(caller, select(syms, 'UntriggeredOrder', market, 'deserialize_enum', 'rmp_serde'))
        records.append(dict(start=va, end=frames[va]['end'], fde=frames[va], cfi=cfi(pair, data, frames[va]),
                            caller=caller, site=site, call_hex=call(caller, site, va), symbol=pair[1].name,
                            original_size=len(rejected), original_sha256=digest(rejected),
                            source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=refs, comparison=bp.compare(body, target, refs)))
        if blob:
            assert blob == body
        blob = body
    return dict(records=records, controls=controls, target_sha256=SHA), blob


def check(root, original):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dyn.iter_relocations()}
    r = slots[MEMCPY]
    assert (r['r_info_type'], r['r_addend']) == (6, 0)
    assert elf.get_section(dyn['sh_link']).get_symbol(r['r_info_sym']).name == 'memcpy'
    tags = []
    for i, name in enumerate(b'st'):
        slot = 0x646e2d0 + 16*i
        r = slots[slot]
        assert r['r_info_type'] == 8
        addr = r['r_addend']
        pos, = elf.address_offsets(addr, 1)
        table, = elf.address_offsets(slot, 16)
        assert data[pos] == name and struct.unpack_from('<Q', data, table+8)[0] == 1
        tags.append(dict(slot=slot, address=addr, name=chr(name)))
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    with (BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        rows = {int(r[0], 16): r for r in list(csv.reader(f, delimiter='\t'))[1:]}
    for va, *_ in CASES:
        assert int(rows[va][1], 16) == frames[va]['end'] == va+256 and not rows[va][-1]
    doc, body = measure(root/'first', original/'first', data, frames)
    assert (doc, body) == measure(root/'repeat', original/'repeat', data, frames)
    doc['tags'] = tags
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', SRC/'Cargo.lock', SRC/'Cargo.toml', SRC/'l/src/lib.rs',
                       SRC/'l/src/book.rs', lib['ABI'], BASE/'RE-001-node115-residual-perp-visitor/probe.rs')}
    return doc, body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-untriggered-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'UntriggeredOrder<M> MessagePack visit_enum, s Trigger / t TrailingStop ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=0,
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, derived order enum visitor',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    assert __debug__
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('original', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root, args.original)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            assert f.read_bytes() == b
    print(bp.summarize([r['comparison'] for r in doc['records']]))
