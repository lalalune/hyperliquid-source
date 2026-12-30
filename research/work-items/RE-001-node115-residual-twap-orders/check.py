"""RE-001 #3929. Static comparison of the four middle TWAP order writers."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = P.parent
ORDER = BASE/'RE-001-node115-residual-untriggered'
common = runpy.run_path(str(ORDER/'check.py'))
bp, lib, digest, SHA = (common[k] for k in ('bp', 'lib', 'digest', 'SHA'))
TWAP = BASE/'RE-006-node115-orderbook-twap-writers'
objects = runpy.run_path(str(TWAP/'objects.py'))['objects']
CASES = [(0x38c8f90, 943, 0x41ba090, 0x41ba1c8, 0x3918d40),
         (0x38c9340, 865, 0x4184f60, 0x4185318, 0x39195a0),
         (0x38c96b0, 943, 0x41bb910, 0x41bba48, 0x391af50),
         (0x38c9a60, 865, 0x4129070, 0x4129428, 0x391a840)]
TAGS = {0x41a0bd0: 'write_address', 0x419f260: 'write_address',
        0x3d4f9a0: 'write_map_len', 0x3d4f6d0: 'write_map_len',
        0x3d50540: 'write_array_len', 0x3d50270: 'write_array_len',
        0x41c6610: 'write_str', 0x41c6110: 'write_str', 0x3d52310: 'to_u8',
        0x3d51450: 'write_uint', 0x3d517e0: 'write_uint',
        0x43bd910: 'do_reserve_and_handle', 0x43bd550: 'finish_grow'}
LITERALS = {0x7c80a4: b'Address', 0x7a03fe: b'u', 0x7a0400: b't',
            0x7a045e: b'a', 0x7a0641: b'p', 0x7a151b: b'T'}


def edges(size, spec):
    if size == 943:
        return [0x7c80a4, 0x41a0bd0, 0x3d4f9a0, 0x3d50540, 0x7a045e, 0x41c6610,
                0x3d52310, 0x3d51450, spec, 0x7a151b, 0x41c6610, 0x3d51450] + [0x43bd910]*8
    return [0x3d4f6d0, 0x3d50270, 0x7a03fe, 0x41c6110, 0x7c80a4, 0x419f260,
            0x7a0400, 0x41c6110, 0x3d4f6d0, 0x3d50270, 0x7a045e, 0x41c6110,
            0x3d52310, 0x7a0641, 0x41c6110, 0x3d517e0, spec, 0x7a151b,
            0x41c6110, 0x3d517e0, 0x43bd550, 0x43bd910]


def measure(folder, data, frames, market, specs):
    files = sorted((folder/'target/release/deps').glob('named-*.rcgu.o'))
    objs = objects(files)
    pairs = {}
    for path in files:
        if '.named.' not in path.name:
            continue
        e = ELFFile(io.BytesIO(path.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if (s.name in objs and s['st_size'] and 'TwapOrder' in s.name and 'orderbook_twap_writers' in s.name
                    and '9serialize17' in s.name and s['st_info']['type'] == 'STT_FUNC'):
                assert s['st_size'] not in pairs
                pairs[s['st_size']] = (e, s)

    def code(va):
        return data[va-4096:frames[va]['end']-4096]

    def decode(va):
        instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code(va), va))
        assert instructions[-1].address + instructions[-1].size == frames[va]['end']
        return instructions

    controls = {}
    cases = CASES[:2] if market == "perp" else CASES[2:]
    records = []
    blob = b''
    offsets = {}
    for va, n, caller, site, spec in cases:
        ins, = [i for i in decode(caller) if i.address == site]
        assert (ins.mnemonic, ins.op_str) == ('call', hex(va))
        pair = pairs[n]
        name = pair[1].name
        (body, rel), = objs[name]
        raw, refs = common['extract'](pair)
        target = code(va)
        assert raw == body and len(body) == len(target) == n
        instructions = decode(va)
        for ref, row, addr in zip(refs, rel, edges(n, spec), strict=True):
            off = ref['offset']
            assert (row['offset'], row['kind'], row['addend']) == (off, ref['type'], -4)
            assert ref['addend'] == -4 and body[off:off+4] == bytes(4)
            i, = [i for i in instructions if i.address+i.size == va+off+4]
            ref['expected'] = addr
            if addr in LITERALS:
                assert ref['type'] == 2 and i.mnemonic == 'lea'
                text = LITERALS[addr]
                assert bytes.fromhex(row['literal']) == text == data[addr:addr+len(text)]
                ref['literal'] = text.decode()
                continue
            tag = 'serialize_field' if addr == spec else TAGS[addr]
            assert ref['type'] == 4 and (i.mnemonic, i.op_str) == ('call', hex(addr))
            if not ref['symbol']:  # STT_SECTION relocation, recover the text section name.
                ref['symbol'] = row['symbol']
            assert tag in ref['symbol'] == row['symbol'] and addr in frames, (hex(addr), ref, row)
            if tag not in ('serialize_field', 'write_address'):
                continue
            (src, rows), = objs[ref['symbol']]
            dst = code(addr)
            assert len(src) == len(dst)
            mask = [dict(type=r['kind'], offset=r['offset'], addend=r['addend'],
                         symbol=r['symbol']) for r in rows]
            comparison = bp.compare(src, dst, mask)
            if addr == spec:
                assert comparison['relocation_qualified']
                for r in mask:
                    assert r['addend'] == -4 and r['type'] in (2, 4)
                    r['expected'] = lib['destination'](addr, dst, r)
                # The two destinations of this call must themselves agree in
                # body AND resolved references, including anonymous data.
                destinations = [(r['offset'], r['type'], r['expected']) for r in mask]
                assert specs.setdefault(n, (src, destinations)) == (src, destinations)
            else:
                assert not comparison['relocation_qualified']
            controls[hex(addr)] = dict(symbol=ref['symbol'], source_sha256=digest(src),
                                       target_sha256=digest(dst), comparison=comparison,
                                       relocations=mask)
        good = lib['qualified']
        assert good(va, body, target, refs)
        assert not good(va, body, target[:-1], refs)
        other = CASES[CASES.index((va, n, caller, site, spec)) ^ 2][0]
        assert not good(other, body, code(other), refs)
        for off in range(n):
            bad = bytearray(target)
            bad[off] ^= 1
            assert not good(va, body, bad, refs)
        if n not in offsets:
            offsets[n] = len(blob)
            blob += body
        pos = offsets[n]
        assert blob[pos:pos+n] == body
        records.append(dict(probe=market, start=va, end=va+n, symbol=name, caller=caller, site=site,
                            call_hex=ins.bytes.hex(), fde=frames[va],
                            cfi=common['cfi'](pair, data, frames[va]), source_offset=pos,
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=refs, comparison=bp.compare(body, target, refs)))
    # The adapter and rmp-serde both emit a newtype writer. Distinguish
    # implementations by their write_str edge, before comparing any bytes.
    alternatives = {}
    for va, n, _, _, _ in cases:
        addr = 0x41a0bd0 if n == 943 else 0x419f260
        writer, = {r['symbol'] for r in controls[hex(addr)]['relocations']
                   if 'write_str' in r['symbol']}
        (name, body, rel), = [
            (k, body, rel) for k, values in objs.items() if 'serialize_newtype_struct' in k
            for body, rel in values if any(r['symbol'] == writer for r in rel)
            and sum('to_hex_raw' in r['symbol'] for r in rel) == 2 and len(rel) == 4
            and any(i.mnemonic == 'mov' and i.op_str == 'ecx, 0x14'
                    for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))]
        expected = [0x64e4d08, 0x41c6610 if n == 943 else 0x41c6110, 0x64e4d08, 0x7c1925]
        refs = []
        for r, dest, kind in zip(rel, expected, (9, 4, 9, 2), strict=True):
            assert (r['kind'], r['addend']) == (kind, -4)
            refs.append(dict(offset=r['offset'], type=kind, symbol=r['symbol'],
                             addend=-4, expected=dest))
        assert refs[0]['symbol'] == refs[2]['symbol']
        assert data[0x7c1925:0x7c1933] == b'expected tuple'
        assert lib['qualified'](addr, body, code(addr), refs)
        alternatives[hex(addr)] = dict(symbol=name, body_hex=body.hex(), relocations=refs,
                                        comparison=bp.compare(body, code(addr), refs))
    return dict(target_sha256=SHA, records=records, controls=controls,
                rmp_newtype_controls=alternatives), blob


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    for va, literal in LITERALS.items():
        assert list(elf.address_offsets(va, len(literal))) == [va]
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    slot, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == 0x64e4d08]
    assert (slot['r_info_type'], slot['r_addend']) == (8, 0x2eabb50)
    assert 0x2eabb50 in frames
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text(encoding="utf-8").splitlines())}
    for va, n, *_ in CASES:
        row = rows[hex(va)]
        assert not row[-1] and int(row[1], 16) == va+n == frames[va]['end']
    def both(prefix):
        specs = {}
        a, left = measure(root/(prefix+'-perp'), data, frames, 'perp', specs)
        b, right = measure(root/(prefix+'-spot'), data, frames, 'spot', specs)
        assert left == right
        for rec in b['records']:
            rec['source_offset'] += len(left)
        return dict(target_sha256=SHA, records=a['records']+b['records'],
                    controls={'perp': a['controls'], 'spot': b['controls']},
                    rmp_newtype_controls={'perp': a['rmp_newtype_controls'],
                                          'spot': b['rmp_newtype_controls']}), left+right

    doc, blob = both('first')
    assert (doc, blob) == both('repeat')
    harness = TWAP/'harness'
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'address.rs', ORDER/'check.py', TWAP/'objects.py',
                       harness/'Cargo.lock', harness/'Cargo.toml', *sorted((harness/'src').glob('*.rs')))}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-twap-order-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'TwapOrder<M> MessagePack Serialize, out-of-line Address ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, derived TWAP order writer',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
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
