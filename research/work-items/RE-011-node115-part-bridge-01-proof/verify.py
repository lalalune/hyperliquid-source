"""RE-011 #3917. Predict EventType dispatch from outside its FDE."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / 'RE-011-i3917-bridge-event-json'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents

START = 0x291f360
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pack(n):
    return struct.pack('<i', n)


def build(tmp):
    vendor = ROOT / 'src/global-constants/vendor/serde_json-1.0.152'
    flags = f'-C symbol-mangling-version=v0 --remap-path-prefix={vendor}=serde_json'
    command = 'cargo +1.95.0 rustc --release --offline --locked -j2 --bin eventbin -- -C save-temps'
    print(command)
    subprocess.run(command.split(), cwd=PROBE, check=True,
                   env=dict(os.environ, RUSTFLAGS=flags, CARGO_TARGET_DIR=tmp))
    found = []
    seeds = {}
    for path in Path(tmp).glob('release/deps/eventbin-*.eventbin.*rcgu.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for section in elf.iter_sections():
            if (section.name.startswith('.text.') and '12variant_seed' in section.name
                    and '9EventType' in section.name and '7StrRead' in section.name):
                key, = [k for k in ('17UnitVariantAccess', '13VariantAccess') if k in section.name]
                check(key not in seeds, 'duplicate seed')
                seeds[key] = elf, section
            if (section.name.startswith('.text.') and '10bridgejson1__' in section.name and '9EventType' in section.name
                    and '11deserializeQ' in section.name and '7StrRead' in section.name):
                found.append((elf, section))
    result, = found
    return result, seeds


def decode(data, addr):
    ins = list(md.disasm(data, addr))
    check(sum(i.size for i in ins) == len(data), 'incomplete decode')
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in boundaries, 'branch outside CFG')
    return ins


def show(i):
    print(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


def calls(ins):
    return [i for i in ins if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM]


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def peer(entry):
    ins = decode(code(entry), entry)
    direct = calls(ins)
    check(len(direct) == 9, 'peer calls')
    peek, _, _, unit, again, error, third, drop, unwind = [i.operands[0].imm for i in direct]
    check(unit == again == third, 'three unit arms')
    indirect = [i for i in ins if i.mnemonic == 'call' and i not in direct]
    add, sub, repeated, cleanup = map(rip, indirect)
    read, de, same = [rip(ins[ins.index(i)-1]) for i in indirect[:3]]
    check(add == repeated and same == de, 'shared panic slots and Locations')
    print('peer', hex(entry), 'direct/indirect calls')
    for i in direct + indirect:
        show(i)
    return {'10peek_error': peek, '12unit_variant': unit, 'E5error': error,
            '13drop_in_place': drop, '_Unwind_Resume': unwind,
            'panic_const_add_overflow': add, 'panic_const_sub_overflow': sub,
            'panic_in_cleanup': cleanup, 'serde_json/src/read.rs': read,
            'serde_json/src/de.rs': de}


def registered(addr):
    w = windows[addr]
    check(w['end'] == ends[addr] and w['target_body_sha256'] == sha(code(addr)), 'helper FDE')
    return w['label']


def resolve(seeds):
    result = peer(0x2925130)
    check(result == peer(0x2925500), 'disagreeing peers')
    for key, label in [('10peek_error', '10peek_error'), ('E5error', '5error'),
                       ('12unit_variant', 'VariantAccess'), ('13drop_in_place', 'serde_json..error')]:
        check(label in registered(result[key]), key)
    for name, marker in [('panic_const_add_overflow', '3add'),
                         ('panic_const_sub_overflow', 'sub_overflow'),
                         ('panic_in_cleanup', 'panic_in_cleanup')]:
        slot = result[name]
        check(marker in registered(dyn[slot]), name)
        print(name, hex(slot), 'RELATIVE', hex(dyn[slot]))
    plt = result['_Unwind_Resume']
    stub = read('.plt', plt, 6)
    slot = plt + 6 + struct.unpack_from('<i', stub, 2)[0]
    rel, = [r for r in node.get_section_by_name('.rela.plt').iter_relocations()
            if r['r_offset'] == slot]
    check(stub[:2] == b'\xff\x25' and rel['r_info_type'] == 7 and
          node.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == '_Unwind_Resume',
          'PLT symbol')
    print('PLT', hex(plt), stub.hex(), hex(slot), '_Unwind_Resume')
    visitor, = [a for a, w in windows.items() if w['id'] == 'node115-fp-bridge-event-json-2864e60']
    registered(visitor)
    lea, = [i for i in decode(code(visitor), visitor) if i.mnemonic == 'lea' and i.op_str.startswith('r8, [rip')]
    show(lea)
    for j, name in enumerate(names):
        slot = rip(lea) + 16*j
        n, = struct.unpack('<Q', read('.data.rel.ro', slot+8, 8))
        check(read('.rodata', dyn[slot], n) == name.encode(), 'visitor spelling')
        print('visitor', j, hex(dyn[slot]), name)
    for key in sorted(seeds):
        elf, section = seeds[key]
        raw = section.data()
        print(key, raw.hex())
        fields = set()
        refs = []
        for r in elf.get_section_by_name('.rela'+section.name).iter_relocations():
            off = r['r_offset']
            sym = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym']).name
            check(r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4, 'seed relocation')
            print('seed RELA', off, r['r_info_type'], -4, sym)
            fields.update(range(off, off+4))
            if '9EventType' in sym and '9visit_str' in sym:
                refs.append(off)
        ref, = refs
        hits = []
        for addr, end in ends.items():
            if end-addr != len(raw):
                continue
            body = code(addr)
            if body[ref-1:ref+4] == b'\xe8' + pack(visitor-addr-ref-4):
                hits.append(addr)
        addr, = hits
        registered(addr)
        show(next(i for i in calls(decode(code(addr), addr)) if i.address == addr+ref-1))
        diff = differences(raw, code(addr))
        print('seed', hex(addr), len(raw), 'raw differences', len(diff), 'outside RELA', sorted(diff-fields))
        check(not diff-fields, 'seed nonrelocated instructions')
        result[key] = addr
    return result


def predict(elf, section, symbols):
    def relas(s):
        for r in elf.get_section_by_name('.rela' + s.name).iter_relocations():
            sym = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
            yield r['r_offset'], r['r_info_type'], r['r_addend'], sym

    raw = section.data()
    check(raw == (PROBE / 'event.o.bin').read_bytes(), 'registered compiler body')
    print('unlinked', sha(raw), raw.hex())
    boundaries = {i.address for i in decode(raw, START)}
    table = elf.get_section_by_name('.rodata.' + section.name[6:])
    check(table.data() == bytes(56), 'table placeholders')
    sums = []
    for offset, kind, add, sym in relas(table):
        check(offset == len(sums)*4 and kind == 2 and
              elf.get_section(sym['st_shndx']).name == section.name, 'arm relocation')
        value = START + sym['st_value'] + add - offset
        check(value + (offset//28)*28 in boundaries, 'arm instruction')
        sums.append(value)
        print('table PC32', offset, 'text+', sym['st_value'], 'A', add, hex(value + offset//28*28))
    check(len(sums) == 14, 'seven arms per table')
    ro = node.get_section_by_name('.rodata')
    hits = []
    for j, (first,) in enumerate(struct.iter_unpack('<i', ro.data()[:ro.data_size//4*4])):
        base = ro['sh_addr'] + 4*j
        if base + first == sums[0] and read('.rodata', base, 56) == b''.join(pack(v-base) for v in sums):
            hits.append(base)
    symbols['table'], = hits
    vector = b''.join(pack(v-hits[0]) for v in sums)
    print('unique vector', hex(hits[0]), vector.hex())
    chunks, offsets, cursor = [], [], 0
    for off, kind, add, sym in relas(section):
        name = sym.name or elf.get_section(sym['st_shndx']).name
        check(raw[off:off+4] == bytes(4) and off >= cursor and sym['st_value'] == 0, 'field')
        if name == table.name:
            key = 'table'
            check(kind == 2 and add in (-4, 24), 'dispatch')
        elif name.startswith('.data.rel.ro'):
            loc = elf.get_section(sym['st_shndx'])
            (pos, typ, shift, file), = relas(loc)
            check((kind, add, pos, typ) == (2, -4, 0, 1), 'Location')
            start = file['st_value'] + shift
            n, line, col = struct.unpack('<QII', loc.data()[8:])
            key = elf.get_section(file['st_shndx']).data()[start:start+n].decode()
            va = symbols[key]
            length, = struct.unpack('<Q', read('.data.rel.ro', va+8, 8))
            check(read('.data.rel.ro', va+16, 8) == loc.data()[16:] and
                  read('.rodata', dyn[va], length).endswith(b'/' + key.encode()), 'source path')
            print('Location', key, line, col)
        else:
            key, = [k for k in symbols if k in name and k != 'table' and (not k.endswith('VariantAccess') or '12variant_seed' in name)]
            check(add == -4 and kind == (9 if key.startswith('panic') else 4), 'call type')
            if key.endswith('VariantAccess'):
                check(all(s in name for s in ['12variant_seed', '9EventType', '7StrRead']), 'seed')
        value = pack(symbols[key] + add - (START + off))
        print('text RELA', off, {2:'PC32', 4:'PLT32', 9:'GOTPCREL'}[kind], key,
              hex(symbols[key]), 'A', add, value.hex())
        chunks.extend([raw[cursor:off], value])
        cursor = off + 4
        offsets.append(off)
    check(len(offsets) == 21, 'text relocation count')
    return raw, b''.join(chunks + [raw[cursor:]]), offsets, vector


def read(name, va, n):
    s = node.get_section_by_name(name)
    delta = va - s['sh_addr']
    check(0 <= delta <= s.data_size-n, name)
    start = s['sh_offset'] + delta
    return image[start:start+n]


def code(addr):
    return read('.text', addr, ends[addr]-addr)


def verify_vector(vector, base, body):
    boundaries = {i.address for i in decode(body, START)}
    for j, (offset,) in enumerate(struct.iter_unpack('<i', vector)):
        check(base + 28*(j//7) + offset in boundaries, 'arm off boundary')


def differences(a, b):
    check(len(a) == len(b), 'body length')
    return {j for j, (x, y) in enumerate(zip(a, b)) if x != y}


if __name__ == '__main__':
    os.chdir(ROOT)
    image = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(image) == DIGEST, 'node digest')
    node = ELFFile(io.BytesIO(image))
    print('Linux x86-64 node #115', DIGEST, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    _, rows, _ = fde_extents(image)
    ends = {r['start']: r['end'] for r in rows}
    windows = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    dyn = {where: add for where, kind, add in struct.iter_unpack(
        '<QQq', node.get_section_by_name('.rela.dyn').data()) if kind == 8}
    print(registered(START), hex(ends[START]))
    lib = Path('src/node115-bridge-event-name-decoder/src/lib.rs').read_text()
    names = [line.strip().strip('",') for line in lib.split('pub const VARIANTS:')[1].splitlines()[1:7]]
    check(len(names) == 6, 'six names')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj, seeds = build(str(Path(tmp).resolve()))
        symbols = resolve(seeds)
        raw, predicted, offsets, vector = predict(*obj, symbols)
    target = code(START)
    diff = differences(raw, target)
    fields = {off+j for off in offsets for j in range(4)}
    print('raw differences', len(diff), 'in', len(fields), 'field bytes, outside', sorted(diff-fields))
    check(len(diff) == 83 and not diff-fields, 'registered baseline')
    print('placed', sha(predicted), predicted.hex())
    print('target', sha(target), 'remaining differences', sorted(differences(predicted, target)))
    check(predicted == target, 'unmasked comparison')
    incoming = [i for i in calls(decode(code(0x1ecde20), 0x1ecde20)) if i.operands[0].imm == START]
    check(len(incoming) == 2, 'caller xrefs')
    for i in incoming:
        show(i)
    for i in decode(target, START):
        if i.mnemonic in ('call', 'jmp') or 'rip' in i.op_str:
            show(i)
    # Corrupt only input data in memory. Swap the quote seed for the object seed.
    other = dict(symbols)
    other['17UnitVariantAccess'] = symbols['13VariantAccess']
    with open(os.devnull, 'w') as sink:
        from contextlib import redirect_stdout
        with redirect_stdout(sink):
            _, wrong, _, _ = predict(*obj, other)
    delta = differences(wrong, target)
    check(delta and delta <= set(range(128, 132)), 'swapped seed control')
    print('wrong quote seed rejected, differing bytes', sorted(delta))
    damaged = bytearray(vector)
    damaged[28] ^= 1
    try:
        verify_vector(damaged, symbols['table'], target)
    except ValueError as e:
        check(str(e) == 'arm off boundary', 'unexpected table failure')
        print('corrupt object cell 0 rejected:', e)
    else:
        raise ValueError('accepted corrupted table')
    verify_vector(vector, symbols['table'], target)
    print('PASS 749/749 placed; 21 fields; 14 arm boundaries; 2 negative controls')
