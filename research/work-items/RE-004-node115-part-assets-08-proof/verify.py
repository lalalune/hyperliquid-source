"""Static placement proof. Run from repository root with a fresh build directory."""
import hashlib
import io
from pathlib import Path
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")
sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node', sha(node), 'python', sys.version.split()[0], 'capstone', cs.__version__, 'elftools', elftools.__version__)
elf = ELFFile(io.BytesIO(node))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
relative = {a: v for a, info, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
got = elf.get_section_by_name('.got')
index = {}
with open('work/index/node-115-fde.tsv') as f:
    next(f)
    for line in f:
        start, end, size, section, addr, cie, *_ = line.split()
        index[int(start, 16)] = (int(size), int(addr, 16), int(cie, 16))


def read(va, size):
    offset, = elf.address_offsets(va, size)
    return node[offset:offset + size]


def body(va):
    size, addr, cie = index[va]
    length, back, delta, extent = struct.unpack('<IIiI', read(addr, 16))
    assert length >= 12 and addr + 4 - back == cie and addr + 8 + delta == va and extent == size
    data = read(va, size)
    print('FDE', hex(addr), hex(va), size, sha(data))
    return data


def decode(va, data):
    ins = list(md.disasm(data, va))
    starts = {i.address for i in ins}
    assert sum(i.size for i in ins) == len(data)
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
    return ins


def rip(i):
    m = i.operands[-1].mem
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def symbol(obj, r):
    return obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])


def object_rows(directory, size):
    for path in sorted(directory.glob('twap.*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize$GT$11deserialize' not in s.name or s['st_size'] != size:
                continue
            sec = obj.get_section(s['st_shndx'])
            assert s['st_info']['type'] == 'STT_FUNC' and s['st_value'] == 0 and sec.data_size == size
            fields = []
            for r in obj.get_section_by_name('.rela' + sec.name).iter_relocations():
                sym = symbol(obj, r)
                ref = obj.get_section(sym['st_shndx']) if sym['st_shndx'] != 'SHN_UNDEF' else None
                assert r['r_addend'] == -4 and sym['st_value'] == 0
                fields.append((r['r_offset'], r['r_info_type'], sym.name or ref.name, ref))
            yield obj, sec.data(), fields


def aliases(obj, table):
    result = []
    assert table.data_size == 192
    for r in obj.get_section_by_name('.rela' + table.name).iter_relocations():
        pos = r['r_offset']
        assert pos == 16 * len(result) and r['r_info_type'] == 1 and r['r_addend'] == 0
        sym = symbol(obj, r)
        assert sym['st_value'] == 0
        value = obj.get_section(sym['st_shndx']).data()
        assert struct.unpack_from('<Q', table.data(), pos+8)[0] == len(value)
        result.append(value)
    assert len(result) == 12
    return result


def check_table(va, keys):
    for n, key in enumerate(keys):
        slot = va + 16*n
        assert struct.unpack('<Q', read(slot+8, 8))[0] == len(key)
        assert read(relative[slot], len(key)) == key


def compare(data, raw, predictions, unresolved):
    differences = {j for j, (x, y) in enumerate(zip(data, raw, strict=True)) if x != y}
    assert differences <= unresolved | {p+j for p in predictions for j in range(4)}
    for p, displacement in predictions.items():
        assert 0 <= p <= len(data) - 4, "prediction offset out of range"
        assert struct.unpack_from('<i', data, p)[0] == displacement
    return sorted(differences)


def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise ValueError('control accepted')


converter = 0x3be4ba0
code = body(converter)
assert sha(code) == '4ba03c8d6a7ee8008d5d4c2b0a2ee0ae9a48122b53d58e2051d0ff449ad11089'
assert sha(code[0x85:0x1b7]) == '7e588a425a2760a911d5a5e25b60f64db954f3e6a73269acd0ae3e3caaa29194'
slot, = [a for a, dest in relative.items() if dest == converter and got['sh_addr'] <= a < got['sh_addr']+got.data_size]
print('unique GOT RELATIVE', hex(slot), '->', hex(converter))
for i in decode(converter, code):
    if i.address in (0x3be4bca, 0x3be4d9e, 0x3be4e96):
        show(i)
        print('RELATIVE', hex(rip(i)), hex(relative[rip(i)]))
    if i.address in (0x3be4c4a, 0x3be4d3a, 0x3be4d91, 0x3be4e8f, 0x3be4e91, 0x3be4ec1):
        show(i)

for mode, va, size, peer in [('json', 0x292b300, 361, 0x292b470), ('rmp', 0x3c4b690, 340, 0x3c4b540)]:
    (obj, raw, fields), = object_rows(Path(sys.argv[1])/mode, size)
    print(mode, 'ET_REL', raw.hex())
    assert [k for _, k, _, _ in fields] == [2, 2, 4, 9, 4]
    assert 'decimal6scaled' in fields[3][2] and 'deserialize_struct' in fields[2][2] and 'custom' in fields[4][2]
    literal = fields[0][3].data()
    keys = aliases(obj, fields[1][3])
    assert literal == b'TwapWireSerde'
    print('R_X86_64_64 x12 addend 0 stride 16', b','.join(keys).decode())
    # The peer supplies the compilation-unit-specific instance of duplicate data.
    ins = decode(peer, body(peer))
    refs = [i for i in ins if i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP]
    name, table = map(rip, refs)
    call, = [i for i in ins if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_MEM]
    assert rip(call) == slot and read(name, len(literal)) == literal
    for i in refs + [call]:
        show(i)
    check_table(table, keys)
    reject(check_table, table, keys[1::-1]+keys[2:])
    predictions, unresolved = {}, set()
    for (p, kind, sym, _), dest in zip(fields, [name, table, None, slot, None]):
        assert raw[p:p+4] == bytes(4)
        print('RELA', p, kind, sym, -4, 'prediction', hex(dest) if dest else 'open')
        if dest is None:
            unresolved.update(range(p, p+4))
        else:
            predictions[p] = dest - 4 - (va+p)
    target = body(va)
    diff = compare(target, raw, predictions, unresolved)
    print('raw differences', diff, 'raw equal', size-len(diff), 'verified', size-len(unresolved), 'open', sorted(unresolved))
    for i in decode(va, target):
        if i.mnemonic == 'call' or i.address-va+i.disp_offset in predictions:
            show(i)
            if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
                body(i.operands[0].imm)
    for pos in [0, size-1, *predictions]:
        bad = bytearray(target)
        bad[pos] ^= 1
        reject(compare, bad, raw, predictions, unresolved)
    print('rejected swapped aliases, first/last bytes and all three displaced-field mutations')
