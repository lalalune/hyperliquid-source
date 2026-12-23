"""RE-007 #3916. Static replay of the #115 spot selector and its local callees."""
import io
import json
from hashlib import sha256
from unittest.mock import patch
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

from build import HERE, ROOT, RUST, compile_route

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
OLD = ROOT / 'research/work-items/RE-007-risk-spot-price-route'
ROUTE = 0x3bf61d0
FUNCTIONS = {
    'route': (ROUTE, 836, '5route17h'),
    'product': (0x3c201e0, 421, '22scaled_product_3c201e017h'),
    'hash': (0x47172c0, 371, 'indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h'),
    'lookup': (0x3ed2180, 244, '12get_index_of17h'),
    'asset': (0x3ed2b10, 244, '12get_index_of17h'),
    'writer': (0x45927a0, 471, '13DefaultHasherNtNtCsgEmfK2I1SDS_4core4hash6Hasher5write'),
}
# Distinguish the 24- and 120-byte buckets by the compiler bodies. The two
# lookup sections have the same lengths, relocation offsets and symbol stems.
LOOKUPS = {
    '9b513b53586a48abd7850782e3686c1c3d9cff170dc4e47387a7cc28362c7ae6': 'lookup',
    'feb74ae230711d0b173ee1a353f53ae101f4a5bcccad31e93ba5a83340c6d6c8': 'asset',
}
# Every function, GOT slot and diagnostic placement is witnessed outside all
# six measured functions. Tuples give the enclosing FDE and instruction VA.
PEERS = {
    'route': (0x3bf4cb0, 0x3bf4db2),  # GOT load
    'product': (0x3c4a040, 0x3c4a168),
    'hash': (0x3c09af0, 0x3c09b32),
    'lookup': (0x3c09af0, 0x3c09b42),
    'asset': (0x3c09af0, 0x3c09c2b),
    'writer': (0x4717440, 0x47174b4),
    'ctx_lv': (0x22e81c0, 0x22e81f1),
    'unwrap': (0x269d6a0, 0x269d70c),
    'bounds': (0x3c09af0, 0x3c09c6e),
    'add_overflow': (0x3ed2280, 0x3ed2332),
    'token': (0x269d6a0, 0x269d705),
    'pair': (0x269d6a0, 0x269d712),
    'scale': (0x3c4b1a0, 0x3c4b25a),
    'map': (0x3c09af0, 0x3c09c61),
    'core': (0x3ed2280, 0x3ed2354),
    'raw88': (0x3ed2280, 0x3ed2367),
    'raw89': (0x3ed2280, 0x3ed232b),
    'raw1886': (0x3ed2280, 0x3ed2347),
}
EXTERNAL = {
    'ctx_lv': ('ctx_lv', 0x3c11570, 871),
    'unwrap': ('_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', 0x1680c10, 25),
    'bounds': ('_RNvNtCsgEmfK2I1SDS_4core9panicking18panic_bounds_check', 0x1680cbf, 61),
    'add_overflow': ('_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow',
                     0x1681da0, 25),
}
# Consumer order, including repeated calls and diagnostic edges.
MAP_FIELDS = ['raw89', 'add_overflow', 'raw1886', 'add_overflow',
              'core', 'bounds', 'raw88', 'add_overflow']
EXPECTED = {
    'route': ['hash', 'lookup'] * 2 + ['hash', 'asset', 'ctx_lv', 'ctx_lv', 'product',
              'token', 'unwrap'] + ['pair', 'bounds'] * 2 + ['map', 'bounds'] * 2,
    'product': ['scale', 'unwrap', 'token', 'unwrap', 'pair', 'bounds'],
    'hash': ['writer'], 'lookup': MAP_FIELDS, 'asset': MAP_FIELDS, 'writer': [],
}
DECODER = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DECODER.detail = True


def digest(data):
    return sha256(data).hexdigest()


def decode(data, va):
    instructions = {ins.address: ins for ins in DECODER.disasm(data, va)}
    assert sum(ins.size for ins in instructions.values()) == len(data)
    return instructions


def word(raw, i=0):
    return struct.unpack_from('<I', raw, i)[0]


class Target:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert digest(self.data) == DIGEST
        self.elf = ELFFile(io.BytesIO(self.data))
        header = self.elf.get_section_by_name('.eh_frame_hdr')
        base, data = header['sh_addr'], header.data()
        assert data[:4] == bytes.fromhex('011b033b') and len(data) == 12 + word(data, 8) * 8
        self.entries = {base + key: base + addr for key, addr in struct.iter_unpack('<ii', data[12:])}
        self.dynamic = {addr: val for addr, info, val in struct.iter_unpack(
            '<QQq', self.elf.get_section_by_name('.rela.dyn').data()) if info == 8}

    def read(self, va, count):
        off, = self.elf.address_offsets(va, count)
        return self.data[off:off + count]

    def frame(self, va):
        fde = self.entries[va]
        size, cie, delta, length = struct.unpack('<IIiI', self.read(fde, 16))
        assert fde + 8 + delta == va and size >= 13 and length > 0
        return fde, fde + 4 - cie, length

    def body(self, va, size):
        assert self.frame(va)[2] == size
        return self.read(va, size)

    def peer_edges(self):
        places = {}
        evidence = {}
        for role, (start, site) in PEERS.items():
            assert start not in {x[0] for x in FUNCTIONS.values()}
            code = self.read(start, self.frame(start)[2])
            ins = decode(code, start)[site]
            if role in FUNCTIONS and role != 'route':
                assert ins.mnemonic == 'call' and ins.bytes[0] == 0xe8
                address = ins.operands[0].imm
            else:
                operand = ins.operands[-1]
                assert operand.type == cs.x86.X86_OP_MEM and operand.mem.base == cs.x86.X86_REG_RIP
                address = site + ins.size + operand.mem.disp
                if role == 'route' or role in EXTERNAL:
                    assert ins.mnemonic == ('mov' if role == 'route' else 'call')
                    referent = ROUTE if role == 'route' else EXTERNAL[role][1]
                    assert self.dynamic[address] == referent and self.read(address, 8) == bytes(8)
                    got = self.elf.get_section_by_name('.got')
                    assert got['sh_addr'] <= address < got['sh_addr'] + got.data_size
                else:
                    assert ins.mnemonic == 'lea'
            if role == 'route':
                assert ins.reg_name(ins.operands[0].reg) == 'r13'
                assert self.read(0x3bf4e32, 15).hex() == '4c89f74c89fe4889da41ffd54885c0'
            elif role in FUNCTIONS:
                assert address == FUNCTIONS[role][0]
            places[role] = address
            evidence[role] = [hex(start), hex(site), ins.bytes.hex(), hex(address)]
        assert len(places) == len(set(places.values()))
        return places, evidence


def read_external(target):
    """Check the four boundaries against archived, separately scoped Rust bodies."""
    archives = {
        'ctx_lv': ('RE-006-node115-orderbook-fde-rebuild', 'bodies.bin', 5816),
        'unwrap': ('RE-002-node115-sysroot-call-link', 'linked-code.bin', 3129),
        'bounds': ('RE-002-node115-std-assert-link', 'linked-code.bin', 288),
        'add_overflow': ('RE-002-node115-p256-keccak-sha2-link', 'linked-code.bin', 0),
    }
    rows = {}
    for name, (packet, blob, offset) in archives.items():
        _, va, length = EXTERNAL[name]
        directory = ROOT / 'research/work-items' / packet
        source = (directory / blob).read_bytes()[offset:offset + length]
        machine = target.body(va, length)
        fields = []
        if name == 'ctx_lv':
            fields = json.loads((directory / 'windows.json').read_bytes())['relocations'][15]
        score = compare(source, machine, fields)
        assert score['relocation_qualified']
        rows[name] = dict(va=hex(va), length=length, source=digest(source), target=digest(machine),
                          raw_equal=score['raw_equal_bytes'], relocation_bytes=score['relocation_bytes'])
    return rows


def relocation_entries(obj, sec):
    rela = obj.get_section_by_name('.rela' + sec.name)
    if rela:
        assert rela['sh_info'] == obj.get_section_index(sec.name)
        symbols = obj.get_section(rela['sh_link'])
        for row in rela.iter_relocations():
            yield row, symbols.get_symbol(row['r_info_sym'])


def functions(obj):
    sections = {}
    for sym in obj.get_section_by_name('.symtab').iter_symbols():
        if sym['st_info']['type'] != 'STT_FUNC':
            continue
        role = next((key for key, (_, size, stem) in FUNCTIONS.items()
                     if stem in sym.name and size == sym['st_size']), None)
        if not role:
            continue
        sec = obj.get_section(sym['st_shndx'])
        assert sec.name == '.text.' + sym.name and sec['sh_flags'] & 4
        assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
        if role == 'lookup':
            role = LOOKUPS[digest(sec.data())]
        assert role not in sections.values()
        sections[sym['st_shndx']] = role
    assert set(sections.values()) == set(FUNCTIONS)
    return sections


def location(obj, sym, target, addr):
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_info']['type'] == 'STT_SECTION' and sym['st_value'] == 0
    assert sec.name.startswith('.data.rel.ro.') and sec.data_size == 24
    (reloc, file_symbol), = relocation_entries(obj, sec)
    assert (reloc['r_offset'], reloc['r_info_type']) == (0, 1)
    assert sec.data() == target.read(addr, 24)
    pointer, count, line, column = struct.unpack('<QQII', sec.data())
    assert pointer == 0 and count > 0
    start = file_symbol['st_value'] + reloc['r_addend']
    path = obj.get_section(file_symbol['st_shndx']).data()[start:start + count]
    assert len(path) == count and path == target.read(target.dynamic[addr], count)
    return [hex(addr), path.decode(), line, column, hex(target.dynamic[addr])]


def unwind(obj, index, target, va):
    """Relocate .eh_frame in isolation. Compare all padding, CIE and CFA bytes."""
    sec = obj.get_section_by_name('.eh_frame')
    rel, = [r for r, s in relocation_entries(obj, sec) if s['st_shndx'] == index]
    assert rel['r_info_type'] == 2 and rel['r_addend'] == 0
    data = sec.data()
    pos = rel['r_offset'] - 8
    cie = pos + 4 - word(data, pos + 4)
    assert 0 <= cie < pos and pos + 4 + word(data, pos) <= len(data)
    cursor, starts = 0, set()
    while cursor <= pos:
        starts.add(cursor)
        cursor += 4 + word(data, cursor)
    assert pos in starts and cie in starts
    c = data[cie:cie + 4 + word(data, cie)]
    f = data[pos:pos + 4 + word(data, pos)]
    site, anchor, extent = target.frame(va)
    assert c[4:11] == bytes.fromhex('00000000017a52') and c[11] == 0
    assert c == target.read(anchor, len(c)) and word(f, 8) == 0
    assert word(f, 12) == extent and f[16] == 0
    placed = f[:4] + struct.pack('<Ii', site + 4 - anchor, va - site - 8) + f[12:]
    assert placed == target.read(site, len(placed))
    return dict(va=hex(site), cie_va=hex(anchor), object_cie_offset=hex(cie),
                object_fde_offset=hex(pos), cie=c.hex(), raw=f.hex(), placed=digest(placed))


def place(source, start, fields, locations):
    raw = bytearray(source)
    for field in fields:
        at = field['offset']
        assert raw[at:at + 4] == bytes(4)
        value = locations[field['symbol']] + field['addend'] - (start + at)
        struct.pack_into('<i', raw, at, value)
    return bytes(raw)


def component(obj, sections, index, target, places, descriptors):
    role = sections[index]
    start, size, _ = FUNCTIONS[role]
    sec = obj.get_section(index)
    original = sec.data()
    instructions = decode(original, start)
    fields = []
    for (rel, sym), expected in zip(relocation_entries(obj, sec), EXPECTED[role], strict=True):
        offset, kind = rel['r_offset'], rel['r_info_type']
        assert rel['r_addend'] == -4
        ins, = [i for i in instructions.values() if i.address + i.size == start + offset + 4]
        if kind == 4:
            actual = sections[sym['st_shndx']]
            assert sym['st_info']['type'] == 'STT_SECTION' and sym['st_value'] == 0
            assert ins.mnemonic in ('call', 'jmp') and ins.imm_size == 4
        elif kind == 9:
            actual, = [k for k, v in EXTERNAL.items() if sym.name == v[0]]
            assert sym['st_shndx'] == 'SHN_UNDEF' and ins.mnemonic in ('mov', 'call', 'jmp')
            assert ins.disp_size == 4 and ins.operands[-1].mem.base == cs.x86.X86_REG_RIP
        else:
            assert kind == 2 and ins.mnemonic == 'lea' and ins.disp_size == 4
            assert ins.operands[-1].mem.base == cs.x86.X86_REG_RIP
            actual = expected
            observed = location(obj, sym, target, places[actual])
            assert descriptors.setdefault(actual, observed) == observed
        assert actual == expected
        fields.append(dict(offset=offset, kind=kind, addend=-4, width=4, symbol=actual))
    linked = place(original, start, fields, places)
    machine = target.body(start, size)
    assert linked == machine
    score = compare(original, machine, fields)
    assert score['relocation_qualified']
    for n, field in enumerate(fields):
        # Perturb only this use, even when the symbol has other consumers.
        incorrect = fields.copy()
        incorrect[n] = {**field, 'addend': field['addend'] + 8}
        assert place(original, start, incorrect, places) != machine
    for ins in decode(linked, start).values():
        if ins.group(cs.CS_GRP_JUMP) and ins.operands[0].type == cs.x86.X86_OP_IMM:
            assert ins.operands[0].imm in instructions or ins.operands[0].imm == places['product']
    record = dict(start=start, end=start + size, source_body_sha256=digest(original),
                  target_body_sha256=digest(machine), placed_sha256=digest(linked),
                  relocations=fields, comparison=score, instructions=len(instructions),
                  unwind=unwind(obj, index, target, start))
    return record, original, linked


def corruptions(obj, sections, target, places):
    # No measured code may select its own placements. Repeat the prediction
    # with the text of all six functions inaccessible to the resolver.
    read = target.read

    def outside(va, length):
        for start, size, _ in FUNCTIONS.values():
            assert va + length <= start or va >= start + size
        return read(va, length)

    with patch.object(target, 'read', outside):
        assert target.peer_edges()[0] == places
    print('Re-derived the same placements with all six measured code ranges inaccessible.')

    def reject(va, check):
        def altered(base, count):
            x = bytearray(read(base, count))
            if base <= va < base + count:
                x[va - base] ^= 1
            return x
        with patch.object(target, 'read', altered):
            try:
                check()
            except AssertionError:
                return
        raise AssertionError(f'accepted damaged evidence at {va:#x}')

    index, = [i for i, role in sections.items() if role == 'route']
    test = lambda: component(obj, sections, index, target, places, {})
    reject(target.frame(ROUTE)[0] + 19, test)
    reject(places['token'] + 16, test)
    reject(target.dynamic[places['map']], test)
    with patch.dict(target.dynamic, {places['ctx_lv']: ROUTE}):
        try:
            target.peer_edges()
        except AssertionError:
            pass
        else:
            raise AssertionError('accepted a redirected order-book reader')
    print('Rejected altered CFA byte, diagnostic line, filename and reader GOT binding.')


def run_build(tmp, target, places, first):
    inputs = compile_route(tmp, test=first, baseline=first)
    obj = ELFFile(io.BytesIO((tmp / 'route.o').read_bytes()))
    sections = functions(obj)
    descriptors, rows, source = {}, {}, {}
    for index, role in sections.items():
        row, raw, linked = component(obj, sections, index, target, places, descriptors)
        rows[role] = row
        source[role] = raw
        if role == 'route':
            placed_route = linked
    assert set(descriptors) == set(PEERS) - set(FUNCTIONS) - set(EXTERNAL)
    if first:
        corruptions(obj, sections, target, places)
        base = ELFFile(io.BytesIO((tmp / 'before.o').read_bytes()))
        old_index, = [key for key, v in functions(base).items() if v == 'route']
        before = base.get_section(old_index).data()
        assert before == (OLD / 'route.bin').read_bytes()
        assert compare(before, placed_route, rows['route']['relocations']) == json.loads(
            (OLD / 'records.json').read_bytes())['comparison']
    return inputs, rows, descriptors, source, placed_route


def main():
    if not __debug__ or sys.argv[1:] not in ([], ['--write']):
        raise SystemExit('Use python3 -B verify.py [--write] without -O')
    print('RE-007 #3916 Linux x86-64 node #115', DIGEST)
    compiler = subprocess.check_output([*RUST, '-Vv'], text=True)
    assert 'host: x86_64-unknown-linux-gnu' in compiler
    print(compiler.strip(), 'pyelftools', elftools.__version__, 'Capstone', cs.__version__, flush=True)
    target = Target()
    places, peers = target.peer_edges()
    external = read_external(target)
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        a = run_build(Path(tmp) / 'a', target, places, True)
        b = run_build(Path(tmp) / 'second-root', target, places, False)
        assert a == b
        first = (Path(tmp) / 'a/route.o').read_bytes()
        assert first == (Path(tmp) / 'second-root/route.o').read_bytes()
        print('Identical objects in distinct build paths. route.o SHA-256', digest(first))
    inputs, rows, locations, raw, placed = a
    print('Two fresh builds agree. Prior token accessor reproduces the original 13 differences.')
    for role in FUNCTIONS:
        r = rows[role]
        score = r['comparison']
        print(role, hex(r['start']), 'raw', score['raw_equal_bytes'], '/', score['bytes'],
              'fields', len(r['relocations']), 'placed', len(raw[role]), 'exact. FDE',
              r['unwind']['va'], 'and CIE exact.')
    prior = json.loads((OLD / 'records.json').read_bytes())['comparison']
    fields = rows['route']['relocations']
    assert not compare((OLD / 'route.bin').read_bytes(), placed, fields)['relocation_qualified']
    for offset in prior['non_relocation_difference_offsets']:
        changed = bytearray(raw['route'])
        changed[offset] ^= 1
        assert not compare(changed, placed, fields)['relocation_qualified']
    for field in fields:
        # The displaced operand passes masking alone. Independent binding must reject it.
        bad = bytearray(placed)
        bad[field['offset']] ^= 1
        assert compare(raw['route'], bad, fields)['relocation_qualified']
        assert place(raw['route'], ROUTE, fields, places) != bad
    wrong = {**places, 'lookup': places['asset'], 'asset': places['lookup']}
    assert place(raw['route'], ROUTE, fields, wrong) != placed
    print('Rejected 13 register corruptions, 19 displacement corruptions and a swapped lookup.')
    print('Rejected', sum(len(r['relocations']) for r in rows.values()),
          'independent +8 placement challenges across all six functions.')
    print('Verified', len(locations), 'Location descriptors and', len(external), 'external bodies.')
    report = dict(target_sha256=DIGEST, rustc=compiler.splitlines(), inputs=inputs, peers=peers,
                  locations=locations, external=external, prior=prior, functions=rows)
    outputs = {'records.json': (json.dumps(report, sort_keys=True, indent=2) + '\n').encode(),
               'route.bin': raw['route'], 'placed.bin': placed,
               'helpers.bin': b''.join(raw[key] for key in FUNCTIONS if key != 'route')}
    for filename, data in outputs.items():
        path = HERE / filename
        if sys.argv[1:]:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(filename, len(data), digest(data))


if __name__ == '__main__':
    main()
