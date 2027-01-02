"""RE-001 #3929. Verify complete pretty JSON trigger and order writers on Linux node 115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = P.parent
ORDER = BASE/'RE-001-node115-residual-untriggered'
common = runpy.run_path(str(ORDER/'check.py'))
bp, lib, digest, SHA = (common[k] for k in ('bp', 'lib', 'digest', 'SHA'))
TWAP = BASE/'RE-006-node115-orderbook-twap-writers'
objects = runpy.run_path(str(TWAP/'objects.py'))['objects']
CASES = [('Perp', 0x38c8840, 0x38c9dd0, 0x38c9efa, 0x38ca540, 0x462cd90, 0x462d14d),
         ('Spot', 0x38c8aa0, 0x38c8d00, 0x38c8e2a, 0x38ca280, 0x4612890, 0x4612c4d)]
STATES = [('Perp', 0x38c6a20, 821, 0x38ca540, 0x4605ea0, 0x460625d),
          ('Spot', 0x38c6fc0, 840, 0x38ca280, 0x4604d40, 0x46050fd)]
SLICES = [('Perp', 0x2d29d10, 0x2d2b240, 0x2d2b36a, 0x2d2ba60, 0x2520f40, 0x252133d),
          ('Spot', 0x2d29f70, 0x2d2a970, 0x2d2aa9a, 0x2d2b7f0, 0x2557910, 0x2557d0d)]
# Corresponding destinations in the two groups. Keep independent RELAs
# and confirm every destination against the instructions of each body.
EARLY = {
    0x7a045e: 0x6168d1, 0x7a0641: 0x6169c9, 0x4649840: 0x25a2440,
    0x464a3c0: 0x258e760, 0x43bd910: 0x231e050, 0x646ed90: 0x6452d78,
    0x646ed78: 0x6452d60, 0x7a03fe: 0x6168cc, 0x7a0400: 0x6168cd,
    0x7a03ff: 0x616834, 0x7a151b: 0x616c4a, 0x4713ba0: 0x26077c0,
    0x3ee7590: 0x2630fd0, 0x4648c20: 0x2590810, 0x3918430: 0x2e46cf0,
    0x7db8e6: 0x5f2167, 0x6493ad0: 0x6433bb0, 0x6493ab8: 0x6433b98,
    0x46708b0: 0x25bf330, 0x7c1933: 0x5f3cbb,
}
SLOTS = {0x64df508: (6, 0, 'memcpy'), 0x64e0b08: (8, 0x5c54800, ''),
         0x64df520: (8, 0x1681da0, ''), 0x64df848: (8, 0x1681e40, ''),
         0x64e4d08: (8, 0x2eabb50, ''), 0x64df730: (8, 0x1680e60, '')}
LOCATIONS = {0x646ed90: (2022, 9), 0x646ed78: (2032, 9), 0x6493ad0: (664, 42), 0x6493ab8: (641, 42)}
LOCATIONS.update({EARLY[a]: coord for a, coord in LOCATIONS.items()})
RESERVE = (4, 'do_reserve_and_handle', 0x43bd910)
EDGES = [(2, 'a', 0x7a045e), (4, 'serialize_entry', 0x4649840),
         (2, 'p', 0x7a0641), (4, 'serialize_entry', 0x464a3c0),
         (9, 'memcpy', 0x64df508), RESERVE, (9, 'Error6syntax', 0x64e0b08),
         RESERVE, RESERVE, RESERVE, (2, 'location', 0x646ed90),
         (9, 'panic_const_add_overflow', 0x64df520), (2, 'location', 0x646ed78),
         (9, 'panic_const_sub_overflow', 0x64df848)]


def cfi(pair, data, frame):
    e, s = pair
    rel = e.get_section_by_name('.rela.eh_frame')
    r, = [r for r in rel.iter_relocations() if
          e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])['st_shndx'] == s['st_shndx']]
    if not ((r['r_info_type'], r['r_addend']) == (2, 0)):
        raise AssertionError()
    obj = lib['frame_record'](e.get_section_by_name('.eh_frame').data(), r['r_offset']-8)
    node = lib['frame_record'](data, frame['fde'])
    # Account only for final DW_CFA_nop padding after the last nonzero opcode.
    padding = len(obj)-len(node)
    if not (padding in (-4, 0, 4) and not frame.get('lsda')):
        raise AssertionError()
    if not (obj[12:] + bytes(max(0, -padding)) == node[12:] + bytes(max(0, padding))):
        raise AssertionError()
    return dict(source=obj.hex(), target=node.hex(), source_extra_nops=padding)


def location(elf, symbol, coord):
    syms = elf.get_section_by_name('.symtab')
    s, = syms.get_symbol_by_name(symbol)
    sec = elf.get_section(s['st_shndx'])
    if not (s['st_value'] == 0 and s['st_size'] == 24):
        raise AssertionError()
    ptr, size, line, col = struct.unpack('<QQII', sec.data())
    if not (ptr == 0 and (line, col) == coord):
        raise AssertionError()
    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not ((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)):
        raise AssertionError()
    path = syms.get_symbol(r['r_info_sym'])
    start = path['st_value']
    name = elf.get_section(path['st_shndx']).data()[start:start+size]
    if not (name.endswith(b'serde_json-1.0.154/src/ser.rs')):
        raise AssertionError()


def measure(folder, case, data, frames, offset, outer):
    state = case in STATES
    if state:
        market, va, length, spec, seq, seq_site = case
        caller, site = va, None
    else:
        market, va, caller, site, spec, seq, seq_site = case
    early = case in SLICES

    def dest_for(a):
        return EARLY.get(a, a) if early else a

    files = sorted((folder/'target/release/deps').glob('named-*.rcgu.o'))
    objs = objects(files)
    pairs, constants, aliases = {}, {}, {}
    for path in files:
        if '.named.' not in path.name:
            continue
        e = ELFFile(io.BytesIO(path.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and s['st_info']['type'] == 'STT_FUNC' and s.name not in objs:
                section = e.get_section(s['st_shndx'])
                if section.name.startswith('.text.') and s['st_size'] == section.data_size:
                    if not (s['st_value'] == 0):
                        raise AssertionError()
                    aliases[s.name] = section.name[6:]
            if s.name.startswith('anon.') and s['st_size']:
                constants[s.name] = e, s
            if s['st_size'] and ('9serialize17' in s.name or '11write_state' in s.name) and 'orderbook_twap_writers' in s.name:
                for tag in ('TwapInner', 'TwapOrder', '11write_state'):
                    if tag in s.name and s['st_info']['type'] == 'STT_FUNC':
                        if not (tag not in pairs):
                            raise AssertionError()
                        pairs[tag] = e, s

    def code(addr):
        return data[addr-4096:frames[addr]['end']-4096]

    def decode(addr):
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code(addr), addr))
        if not (ins[-1].address+ins[-1].size == frames[addr]['end']):
            raise AssertionError()
        return ins

    def direct(addr, where, dest):
        i, = [i for i in decode(addr) if i.address == where]
        if not ((i.mnemonic, i.op_str) == ('call', hex(dest))):
            raise AssertionError()
        return i.bytes.hex()

    if early:
        asset = 0x2590000 if spec == 0x2d2ba60 else 0x25b0f10
        asset_site = direct(spec, spec+0xd4, asset)
        decimal = 0x243c060 if asset == 0x2590000 else 0x2e06970
        direct(asset, asset+0x4f, decimal)
        table = 0x5ee1da if asset == 0x2590000 else 0x616eed
        load_at = decimal+0x22
    else:
        asset = 0x4504e20 if spec == 0x38ca540 else 0x37be790
        asset_site = direct(spec, spec+0x114, asset)
        table = 0x7d3cd3 if asset == 0x4504e20 else 0x7a1643
        decimal = asset
        load_at = asset+0x30
    load, = [i for i in decode(decimal) if i.address == load_at]
    if not (load.mnemonic == 'lea' and 'rip' in load.op_str):
        raise AssertionError()
    if not (load.address+load.size+int.from_bytes(load.bytes[-4:], 'little', signed=True) == table):
        raise AssertionError()
    if not (data[table:table+200] == b''.join(f'{n:02}'.encode() for n in range(100))):
        raise AssertionError()
    chain = [direct(seq, seq_site, caller)]
    if not state:
        chain.append(direct(caller, site, va))
    calls = [int(i.op_str, 16) for i in decode(caller)
             if i.mnemonic == 'call' and i.op_str.startswith('0x')]
    keys = [i.address+i.size+int.from_bytes(i.bytes[-4:], 'little', signed=True)
            for i in decode(caller) if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip')]
    if not state:
        if not (calls == list(map(dest_for, [0x4713ba0, 0x3ee7590, 0x4713ba0, va, 0x4713ba0,
                                            spec, 0x4648c20, 0x3918430]+[0x43bd910]*4))):
            raise AssertionError()
        if not (keys == list(map(dest_for, [0x7a03fe, 0x7a0400, 0x7a03ff, 0x7a151b]))):
            raise AssertionError()
        if not (bytes(data[k] for k in keys) == b'utsT'):
            raise AssertionError()
    if state:
        pair = pairs['11write_state']
        key = (4, 'serialize_key', 0x4713ba0)
        number = (4, '6number', 0x4648c20)
        edges = [(2, 'u', 0x7a03fe), key, (4, 'serialize_raw', 0x3ee7590),
                 (2, 's', 0x7a03ff), key, (4, 'TwapSpec', spec),
                 (2, 't', 0x7a0400), number,
                 (2, 'n', 0x7a0454), key, (4, 'collect_str', 0x4592eb0),
                 (2, 'e', 0x7a0455), (4, 'execution', 0x4646890)]
        if length == 821:
            edges.append((4, 'notional', 0x39182f0))
            load, = [i for i in decode(0x39182f0) if i.address == 0x39182f8]
            if not (load.mnemonic == 'lea' and 'rip' in load.op_str):
                raise AssertionError()
            if not (load.address+load.size+int.from_bytes(load.bytes[-4:], 'little', signed=True) == 0x7a0456):
                raise AssertionError()
            if not (('jmp', '0x4649110') in [(i.mnemonic, i.op_str) for i in decode(0x39182f0)]):
                raise AssertionError()
        else:
            edges.extend([(2, 'E', 0x7a0456), (4, 'notional', 0x4649110)])
        edges += [(2, 'S', 0x7a0457), number, (4, 'finish', 0x3918430),
                  (9, 'Error6syntax', 0x64e0b08), (2, 'unreachable', 0x7db8e6),
                  (2, 'location', 0x6493ad0), (9, 'panicking5panic', 0x64df730)]
        edges += [RESERVE]*4 + EDGES[10:12]
        if not (keys == [d for kind, tag, d in edges if kind == 2 and len(tag) == 1]):
            raise AssertionError()
        if not (data[0x7a0454:0x7a0458] == b'neES'):
            raise AssertionError()
    elif outer:
        key = (4, 'serialize_key', 0x4713ba0)
        edges = [(2, 'u', keys[0]), key, (4, 'serialize_raw', 0x3ee7590),
                 (2, 't', keys[1]), key, (4, 'TwapInner', va),
                 (2, 's', keys[2]), key, (4, 'TwapSpec', spec),
                 (2, 'T', keys[3]), (4, 'write_timestamp', 0x4648c20),
                 (4, 'SerializeStruct$GT$3end', 0x3918430),
                 (2, 'unreachable', 0x7db8e6), (2, 'location', 0x6493ad0),
                 (9, 'panicking5panic', 0x64df730)] + [RESERVE]*4 + EDGES[10:12]
        va, pair, length = caller, pairs['TwapOrder'], 656
    else:
        edges, pair, length = EDGES, pairs['TwapInner'], 595
    body, refs = common['extract'](pair)
    name = pair[1].name
    (raw, rows), = objs[name]
    target = code(va)
    if not (body == raw and len(body) == len(target) == length):
        raise AssertionError()
    ins = decode(va)
    for ref, row, (kind, tag, addr) in zip(refs, rows, edges, strict=True):
        addr = dest_for(addr)
        pos = ref['offset']
        if not ((ref['type'], ref['addend']) == (kind, -4)):
            raise AssertionError()
        if not ((row['kind'], row['addend'], row['offset']) == (kind, -4, pos)):
            raise AssertionError()
        if not (body[pos:pos+4] == bytes(4)):
            raise AssertionError()
        i, = [i for i in ins if i.address+i.size == va+pos+4]
        ref['expected'] = addr
        if kind == 2:
            if not (i.mnemonic == 'lea'):
                raise AssertionError()
            if addr in LOCATIONS:
                location(constants[ref['symbol']][0], ref['symbol'], LOCATIONS[addr])
                ref['serde_json_line_column'] = LOCATIONS[addr]
            elif tag == 'unreachable':
                obj, symbol = constants[ref['symbol']]
                if not (obj.get_section(symbol['st_shndx']).data() == data[addr:addr+40]):
                    raise AssertionError()
            else:
                if not (bytes.fromhex(row['literal']) == tag.encode() == data[addr:addr+1]):
                    raise AssertionError()
                ref['literal'] = tag
        else:
            if not ref['symbol']:
                # STT_SECTION with addend -4 addresses the start of this function.
                if not (kind == 4 and row['symbol'] in objs):
                    raise AssertionError()
                ref['symbol'] = row['symbol']
            if tag == 'execution' and 'notional' in ref['symbol']:
                alias, = [k for k, v in aliases.items() if tag in k and v == ref['symbol']]
                ref['alias'] = alias
                tag = 'notional'
            if not (tag in row['symbol'] == ref['symbol']):
                raise AssertionError((tag, row, ref))
            if kind == 4:
                if not ((i.mnemonic, i.op_str) == ('call', hex(addr)) and addr in frames):
                    raise AssertionError()
            else:
                if not (addr in SLOTS and 'rip' in i.op_str and i.mnemonic in ('mov', 'call')):
                    raise AssertionError()
    good = lib['qualified']
    if not (good(va, body, target, refs)):
        raise AssertionError()
    if not (not good(va, body, target[:-1], refs)):
        raise AssertionError()
    cases = STATES if state else SLICES if early else CASES
    other = cases[1-cases.index(case)][2 if outer else 1]
    if not (not good(va, body, code(other), refs)):
        raise AssertionError()
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        if not (not good(va, body, bad, refs)):
            raise AssertionError()

    controls = {}
    helpers = {r['expected']: r['symbol'] for r in refs
               if r['type'] == 4 and r['expected'] != dest_for(0x43bd910)}
    if not outer and not state:
        helpers[caller] = pairs['TwapOrder'][1].name
    expected_edges = {
        0x4649840: [0x4713ba0, 0x7db8e6, 0x6493ad0, 0x64df730]+[0x43bd910]*3,
        0x4713ba0: [0x64df508, 0x43bd910, 0x46708b0, 0x7db8e6, 0x6493ab8,
                    0x64df730]+[0x43bd910]*4,
        0x3ee7590: [0x64e4d08, 0x46708b0, 0x7c1933, 0x46708b0]+[0x43bd910]*3,
        0x3918430: [0x64df508, 0x43bd910, 0x43bd910, 0x43bd910, 0x646ed78, 0x64df848],
    }
    expected_edges = {dest_for(k): list(map(dest_for, v)) for k, v in expected_edges.items()}
    for addr, symbol in helpers.items():
        # LLVM can give the same complete helper section two ELF symbols.
        section = aliases.get(symbol, symbol)
        (src, rel), = objs[section]
        dst = code(addr)
        control = dict(symbol=symbol, section=section, source_length=len(src), target_length=len(dst),
                       source_sha256=digest(src), target_sha256=digest(dst))
        if addr in expected_edges:
            expected = expected_edges[addr]
            mask = [dict(type=r['kind'], offset=r['offset'], symbol=r['symbol'],
                         addend=r['addend'], expected=d) for r, d in zip(rel, expected, strict=True)]
            for r in mask:
                dest = r['expected']
                if not (r['type'] == (9 if dest in SLOTS else 4 if dest in frames else 2)):
                    raise AssertionError()
            if not (all(r['addend'] == -4 for r in mask)):
                raise AssertionError()
            if not (good(addr, src, dst, mask)):
                raise AssertionError()
            control.update(relocations=mask, comparison=bp.compare(src, dst, mask))
        else:
            if not (len(src) != len(dst)):
                raise AssertionError()
        controls[hex(addr)] = control
    return dict(start=va, end=va+length, probe=market, root='state' if state else 'slice' if early else 'vec', symbol=name, fde=frames[va],
                cfi=cfi(pair, data, frames[va]), order=None if state else caller, trigger_site=site,
                sequence=seq, sequence_site=seq_site, chain_hex=chain, keys=keys,
                direct_calls=calls, spec_asset_call=asset_site, asset_writer=asset,
                decimal_writer=decimal, decimal_table=table, source_offset=offset, source_body_sha256=digest(body),
                target_body_sha256=digest(target), relocations=refs, controls=controls,
                comparison=bp.compare(body, target, refs)), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    slots = {}
    for r in rela.iter_relocations():
        addr = r['r_offset']
        if addr in SLOTS or addr in LOCATIONS:
            if not (addr not in slots):
                raise AssertionError()
            slots[addr] = (r['r_info_type'], r['r_addend'],
                           elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name)
    if not (slots == {**SLOTS, **{a: (8, 0x449ad3, '') for a in LOCATIONS}}):
        raise AssertionError()
    for addr, coord in LOCATIONS.items():
        pos, = elf.address_offsets(addr, 24)
        _, n, line, col = struct.unpack_from('<QQII', data, pos)
        if not ((n, line, col) == (59, *coord)):
            raise AssertionError()
        if not (data[0x449ad3:0x449ad3+n].endswith(b'/serde_json/src/ser.rs')):
            raise AssertionError()
    for addr in (0x7a045e, 0x7a0641, 0x7a03fe, 0x7a0400, 0x7a03ff, 0x7a151b, 0x449ad3):
        for a in {addr, EARLY.get(addr, addr)}:
            if not (list(elf.address_offsets(a)) == [a]):
                raise AssertionError()
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text().splitlines())}
    records, blob = [], b''
    if not (data[0x7c1933:0x7c1935] == b'0x'):
        raise AssertionError()
    if not (data[0x7db8e6:0x7db8e6+40] == b'internal error: entered unreachable code'):
        raise AssertionError()
    if not (data[0x5f3cbb:0x5f3cbd] == b'0x'):
        raise AssertionError()
    if not (data[0x5f2167:0x5f2167+40] == data[0x7db8e6:0x7db8e6+40]):
        raise AssertionError()
    for cases, outer, label, size in [(CASES, False, '', 595), (CASES, True, 'order-', 656),
                                      (SLICES, False, 'slice-', 595),
                                      (SLICES, True, 'slice-order-', 656)]:
        group = []
        for case in cases:
            market = case[0]
            va = case[2 if outer else 1]
            row = rows[hex(va)]
            if not (not row[-1] and int(row[1], 16) == va+size == frames[va]['end']):
                raise AssertionError()
            first, repeat = [measure(root/(label+prefix+'-'+market), case, data,
                                     frames, len(blob), outer) for prefix in ('first', 'repeat')]
            if not (first == repeat):
                raise AssertionError()
            record, body = first
            records.append(record)
            blob += body
            group.append((record, body))
        (left, a), (right, b) = group
        if not (a == b and left['symbol'] != right['symbol']):
            raise AssertionError()
        diffs = [i for i, (r, s) in enumerate(zip(left['relocations'], right['relocations'],
                                                 strict=True)) if r['expected'] != s['expected']]
        if not (diffs == ([5, 8] if outer else [])):
            raise AssertionError()
        if outer:
            # The two specification callees have distinct placements.
            for _, _, _, _, spec, _, _ in cases:
                if not (frames[spec]['end']-spec == (613 if cases is SLICES else 696)):
                    raise AssertionError()
    for case in STATES:
        market, va, size = case[:3]
        row = rows[hex(va)]
        if not (not row[-1] and int(row[1], 16) == va+size == frames[va]['end']):
            raise AssertionError()
        first, repeat = [measure(root/('state-'+prefix+'-'+market), case, data,
                                 frames, len(blob), False) for prefix in ('first', 'repeat')]
        if not (first == repeat):
            raise AssertionError()
        record, body = first
        records.append(record)
        blob += body
    if not (len({r['symbol'] for r in records}) == len(records)):
        raise AssertionError()
    if not (len({r['start'] for r in records}) == len(records)):
        raise AssertionError()
    harness = TWAP/'harness'
    sources = {str(f): digest(f.read_bytes()) for f in
               (P/'build.sh', P/'orders.sh', P/'order.rs', P/'slices.sh',
                P/'states.sh', P/'roots.rs', P/'state.rs', ORDER/'check.py', TWAP/'objects.py', harness/'Cargo.lock',
                harness/'Cargo.toml', *sorted((harness/'src').glob('*.rs')))}
    return dict(target_sha256=SHA, sources=sources, slots=slots, records=records), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-twap-json-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        label = ('TwapInner<M> pretty JSON Serialize, optional a and required p' if i % 4 < 2
                 else 'TwapOrder<M> pretty JSON Serialize, out-of-line T field')
        if r['root'] == 'state':
            label = 'TwapState<M> pretty JSON writer, u s t n e E S'
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'{label} ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, TWAP trigger, order and state writers',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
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
            if not (f.read_bytes() == b):
                raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))
