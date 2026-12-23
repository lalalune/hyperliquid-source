"""Offline placement comparison. Run from repository root, without python -O."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parent
WS = ROOT.parent / 'RE-006-node115-orderbook-ws-thinlto'
BUILD = Path('work/p10build').resolve()
TRIPLE = 'x86_64-unknown-linux-gnu'
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
image = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(image) == digest
elf = ELFFile(io.BytesIO(image))
loads = [p for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
owners = (0x58dfbc0, 0x58dff20)
links = (0x58df790, 0x58df360)
rests = (0x5911b30,)
wrappers = (0x58e1400, 0x58e1f40, 0x58e2a80, 0x58e36c0)
wanted = set(owners + links + rests + wrappers + (0x4de02d0,))


def read(va, n):
    for p in loads:
        off = va - p['p_vaddr']
        if 0 <= off <= p['p_filesz'] - n:
            j = p['p_offset'] + off
            return image[j:j+n]
    raise ValueError(hex(va))


def decode(va, data):
    ins = list(md.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    return ins


def ranges():
    result = {}
    with open('work/index/node-115-fde.tsv') as f:
        for r in csv.DictReader(f, delimiter='\t'):
            va = int(r['start_va'], 0)
            if va not in wanted:
                continue
            a = int(r['fde_va'], 0)
            length, back, delta, size = struct.unpack('<IIiI', read(a, 16))
            cie = a + 4 - back
            assert length >= 12 and cie == int(r['cie_va'], 0)
            assert read(cie+4, 6) == b'\0\0\0\0\x01z'
            assert read(cie+23, 2) == b'\x1b\x1b' and a + 8 + delta == va
            assert va + size == int(r['end_va'], 0) and r['section'] == '.text'
            result[va] = read(va, size)
            print(f'FDE {a:x} {va:x}+{size}')
    assert result.keys() == wanted
    return result


def rebuild():
    doc = json.loads((WS/'windows.json').read_text())
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    assert version == doc['toolchain']
    print(version)
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO_PROFILE')}
    env.update(CARGO_TARGET_DIR=str(BUILD), RUSTFLAGS='-C save-temps', CARGO_BUILD_JOBS='2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', TRIPLE,
                    '--offline', '--locked'], env=env, cwd=WS/'harness', check=True)
    by_name = {r['id']: r['compiled_symbol'] for r in doc['records']}
    need = {'.text.' + by_name[w['id']]: w for w in doc['windows']
            if w['start'] in owners + links + rests}
    out = {}
    for path in sorted((BUILD/TRIPLE/'release/deps').glob('hl_re006_ob_bin-*.hl_re006_ob_l1-*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for name, w in need.items():
            sec = obj.get_section_by_name(name)
            if sec is None:
                continue
            va = w['start']
            body = sec.data()
            assert va not in out and sha(body) == w['source']['body_sha256']
            assert sha(target[va]) == w['target_body_sha256'] and len(body) == len(target[va])
            rs = obj.get_section_by_name('.rela'+name)
            syms = obj.get_section(rs['sh_link'])
            fields = {}
            for r in rs.iter_relocations():
                sym = syms.get_symbol(r['r_info_sym'])
                key = sym.name or obj.get_section(sym['st_shndx']).name
                off = r['r_offset']
                assert r['r_addend'] == -4 and r['r_info_type'] in (2, 4, 9)
                assert body[off:off+4] == bytes(4)
                fields[off] = (r['r_info_type'], key)
            gaps = {o+j for o in fields for j in range(4)}
            assert len(gaps) == 4*len(fields)
            assert all(a == b or j in gaps for j, (a,b) in enumerate(zip(body, target[va])))
            out[va] = body, fields, obj
            print(f'object {va:x} {name} {sha(body)}')
    assert out.keys() == set(owners + links + rests)
    return out


def refs(va):
    # Decode only independent peer operands for placement.
    assert va in links + rests
    fields = objects[va][1]
    found = {}
    for i in decode(va, target[va]):
        if i.mnemonic == 'call' and i.imm_size == 4:
            off, addr = i.imm_offset, i.operands[0].imm
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            off, addr = i.disp_offset, i.address+i.size+i.disp
        else:
            continue
        pos = i.address-va+off
        if pos in fields:
            found[pos] = addr
    assert found.keys() == fields.keys()
    return found


def location(addr):
    length, line, col = struct.unpack('<QII', read(addr+8, 16))
    return read(relative[addr], length).decode(), line, col


def placements():
    same = {}
    orders = 'l1/src/book/book_orders.rs'
    for va in links + rests:
        peer = refs(va)
        for off, addr in peer.items():
            k, name = objects[va][1][off]
            if k != 2 and any((k, name) in objects[u][1].values() for u in owners):
                assert same.setdefault((k, name), addr) == addr, (name, hex(addr))
                print(f"peer {va:x}+{off:x} -> {addr:x} {name}")
        if va in links:
            anchor = peer[0x3b4]
            assert location(anchor) == (orders, 81, 40)
            assert peer[0x3c1] == anchor+24 and location(anchor+24) == (orders, 89, 40)
            for n, desc in enumerate([('l1/src/qtys/impl_sz.rs', 9, 1),
                                      (orders, 137, 44), (orders, 145, 44)], 2):
                addr = anchor + 24*n
                assert location(addr) == desc
                assert same.setdefault(desc[1], addr) == addr
                print(f'link {va:x}+3b4 -> {anchor:x} +{24*n} {addr:x}', *desc)
        else:
            for off, role in [(0x25c, 'literal'), (0x263, 'debug'), (0x26a, 'level')]:
                assert objects[va][1][off][0] == 2
                assert same.setdefault(role, peer[off]) == peer[off]
                print(f'rest {va:x}+{off:x} {role} {peer[off]:x}')
    assert location(same['level']) == ('l1/src/book/level.rs', 32, 54)
    v = same['debug']
    assert read(v, 24) == struct.pack('<QQQ', 0, 0, 1)
    fmt = relative[v+24]
    assert any(i.mnemonic == 'lea' and i.disp_size == 4 and
               read(i.address+i.size+i.disp, 15) == b'TryFromIntError'
               for i in decode(fmt, read(fmt, 0x2c)))
    print(f'Debug fmt {fmt:x} TryFromIntError')
    packet = ROOT.parent/'RE-001-node115-foundation-map-demotion'/'records.json'
    data = json.loads(packet.read_text())
    assert data['target_sha256'] == digest
    row, = [r for r in data['records'] if r['method'] == 'remove' and
            r['target_body_sha256'] == sha(target[0x4de02d0])]
    assert row['start'] == 0x4de02d0 and row['end']-row['start'] == 613
    base = row['source_offset']
    rebuilt = bytes.fromhex((packet.parent/'rebuilt.hex').read_text())[base:base+613]
    assert sha(rebuilt) == row['source_body_sha256']
    gaps = {r['offset']+j for r in row['relocations'] for j in range(4)}
    delta = {j for j, (a,b) in enumerate(zip(rebuilt, target[row['start']])) if a != b}
    assert len(gaps) == 24 and len(delta) == 19 and delta <= gaps
    print('map raw=594/613 nonfields=589/589', row['symbol'], row['target_body_sha256'])
    same['map'] = row['start']
    return same


print('node115', digest)
target = ranges()
relative, imports = {}, {}
dyn = elf.get_section_by_name('.dynsym')
for addr, info, add in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if info == 8:
        relative[addr] = add
    elif info & 0xffffffff == 6:
        imports[addr] = dyn.get_symbol(info >> 32).name
objects = rebuild()
symbols = placements()


def data_role(obj, name):
    raw = obj.get_section_by_name(name).data()
    if name.startswith('.rodata'):
        assert raw == b'called `Result::unwrap()` on an `Err` value'
        assert raw == read(symbols['literal'], len(raw))
        return 'literal'
    sec = obj.get_section_by_name('.rela'+name)
    rel, = sec.iter_relocations()
    assert rel['r_info_type'] == 1
    sym = obj.get_section(sec['sh_link']).get_symbol(rel['r_info_sym'])
    child = obj.get_section(sym['st_shndx'])
    if len(raw) == 32:
        assert rel['r_addend'] == 0
        assert raw[:24] == read(symbols['debug'], 24) and rel['r_offset'] == 24
        assert 'TryFromIntError' in child.name and 'Debug3fmt' in child.name
        return 'debug'
    _, length, line, col = struct.unpack('<QQII', raw)
    assert rel['r_offset'] == 0 and child.data()[rel['r_addend']:][:length] == b'l1/src/unlink.rs'
    return {(27, 9): 9, (29, 47): 'level', (39, 44): 137, (43, 44): 145}[line, col]


def predict(va):
    raw, fields, obj = objects[va]
    assert len(fields) == 18
    print(f'unlinked {va:x}', raw.hex())
    expected = {}
    for off, (kind, name) in sorted(fields.items()):
        if kind == 2:
            role = data_role(obj, name)
        elif 'PriorityMap6remove' in name:
            assert kind == 4
            role = 'map'
        else:
            role = (kind, name)
        addr = symbols[role]
        suffix = ''
        if kind == 9:
            if name == 'memcpy':
                assert imports[addr] == name
                suffix = ' GLOB_DAT memcpy'
            else:
                suffix = f' RELATIVE {relative[addr]:x}'
        value = struct.pack('<i', addr - 4 - (va+off))
        expected[off] = value
        print(f'+{off:03x} R_X86_64_{ {2:"PC32",4:"PLT32",9:"GOTPCREL"}[kind]} '
              f'{name} A=-4 S={addr:x}{suffix} predicted={value.hex()}')
    return expected


def mismatch(body, raw, expected):
    # Compare disjoint slices. Never write instructions or fill operand holes.
    cursor = 0
    errors = []
    for off, value in sorted(expected.items()):
        if body[cursor:off] != raw[cursor:off]:
            errors.append(('text', cursor))
        if body[off:off+4] != value:
            errors.append(('field', off))
        cursor = off+4
    if body[cursor:] != raw[cursor:]:
        errors.append(('text', cursor))
    return errors


def check(va, other):
    actual = target[va]
    raw = objects[va][0]
    expected = predict(va)
    assert not mismatch(actual, raw, expected)
    diff = sum(a != b for a,b in zip(actual, raw))
    assert diff == 56
    ins = decode(va, actual)
    starts = {i.address for i in ins}
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
               for i in branches)
    path = [i for i in ins if 0x1cf <= i.address-va <= 0x21d]
    branch, = [i for i in path if i.mnemonic == 'je']
    call, = [i for i in path if i.mnemonic == 'call']
    assert branch.operands[0].imm == call.address+call.size == va+0x200
    assert call.operands[0].imm == symbols['map']
    for i in path:
        print(f'{i.address:x} {i.mnemonic} {i.op_str}')
    print(f'{va:x} branches={len(branches)} raw={len(raw)-diff}/860 '
          'nonfields=788/788 predicted=72/72 total=860/860')
    for off in expected:
        corrupt = bytearray(actual)
        corrupt[off] ^= 1
        assert mismatch(corrupt, raw, expected) == [('field', off)]
    print('rejected 18 individual one-bit field corruptions')
    for off in (0x128, 0x33b):
        wrong = symbols[objects[other][1][off]]
        swapped = dict(expected)
        swapped[off] = struct.pack('<i', wrong-4-(va+off))
        assert mismatch(actual, raw, swapped) == [('field', off)]
        print(f'rejected opposite class +{off:x} destination={wrong:x}')


for n, va in enumerate(wrappers):
    edges = [(i.address, i.operands[0].imm) for i in decode(va, target[va])
             if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM
             and i.operands[0].imm in owners]
    (site, dest), = edges
    assert dest == owners[n//2]
    print(f'wrapper {va:x} {site:x} call {dest:x}')
for index, va in enumerate(owners):
    check(va, owners[1-index])
