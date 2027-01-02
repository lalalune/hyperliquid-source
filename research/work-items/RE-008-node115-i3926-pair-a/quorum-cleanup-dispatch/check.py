"""RE-008 #3926. Join quorum exception call sites to Rust cleanup and ELF imports."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

with contextlib.redirect_stdout(io.StringIO()):
    ctx = runpy.run_path(str(Path(__file__).parent.parent/'quorum-frame-link/check.py'))
read, refs, w, elf = (ctx[k] for k in ('read', 'relocations', 'w', 'elf'))
print('RE-008 #3926 node115', ctx['digest'], 'capstone', capstone.__version__)
row = ctx['doc']['records'][0]
base = int(row['start'], 16)
assert base == 0x28aa050
obj = ELFFile((w/'a'/row['object']).open('rb'))
rela = list(refs(obj, row['section']))
assert len(rela) == 10
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def disasm(va, code):
    ins = list(md.disasm(code, va))
    assert sum(i.size for i in ins) == len(code)
    return {i.address: i for i in ins}


def bind(obj, sec, va, bindings):
    code = bytearray(obj.get_section_by_name(sec).data())
    target = read(va, len(code))
    print(sec, hex(va), 'raw', sum(x == y for x, y in zip(code, target)), len(code), code.hex())
    assert len(list(refs(obj, sec))) == len(bindings)
    for (offset, kind, name, add), (want, dest) in zip(refs(obj, sec), bindings):
        assert want in name and add == -4 and kind == (9 if dest >= 0x6400000 else 4)
        print(hex(va+offset), kind, name, add, hex(dest))
        struct.pack_into('<i', code, offset, dest+add-va-offset)
    assert code == target
    print('placed', len(code), target.hex())
    return disasm(va, target)


drain = ('dying_next', 0x2447f90)
drop = ('4drop17h', 0x246e3a0)
collect = ('from_iter', 0x22bdfa0)
caller = bind(obj, row['section'], base, [
    collect, ('ext_weigh', 0x64e6a98), drain,
    collect, ('share_has_quorum', 0x2738a80), drain,
    drop, drop, ('_Unwind_Resume', 0x63f0a50), ('panic_in_cleanup', 0x64df4c0)])
assert rela[2][2] == rela[5][2] and rela[6][2] == rela[7][2]
objects = [ELFFile(p.open('rb')) for p in sorted((w/'a').glob('*.o'))]
(owner, sym), = [(o, s) for o in objects for s in o.get_section_by_name('.symtab').iter_symbols()
                 if s.name == rela[6][2] and s['st_size']]
sec = owner.get_section(sym['st_shndx']).name
assert sym['st_value'] == 0 and sym['st_size'] == 139 and 'BTreeMap' in sym.name
assert list(refs(owner, sec)) == [(119, 4, rela[2][2], -4)]
helper = bind(owner, sec, drop[1], [drain])
assert helper[0x246e421].mnemonic == 'jne' and helper[0x246e421].operands[0].imm == 0x246e410
(fde, _), = ctx['index'][drop[1]]
frame = read(fde, 44)
assert struct.unpack_from('<I4xiI', frame) == (40, drop[1]-fde-8, 139)
print('drop FDE', hex(fde), frame.hex())


def decode(data):
    # LPStart omitted, indirect pcrel sdata4 types. This table uses ULEB call sites.
    assert data[:5] == bytes.fromhex('ff9b2d0128')
    assert data[45:] == bytes.fromhex('7f000000000000')  # SLEB -1, no next, empty list
    stream = iter(data[5:45])

    def leb():
        result = 0
        for shift in range(0, 35, 7):
            byte = next(stream)
            result |= (byte & 127) << shift
            if byte < 128:
                return result
        raise ValueError('overlong')

    sites = []
    end = 0
    for _ in range(7):
        start, length, pad, action = [leb() for _ in range(4)]
        assert start == end and length and action in (0, 1)
        end = start+length
        assert not pad or base+pad in caller
        sites.append((base+start, base+end, base+pad if pad else 0, action))
    assert not list(stream) and end == len(bytes.fromhex(row['target']))
    return sites


def dispatch(data):
    sites = decode(data)
    edges = []
    for i in caller.values():
        if i.mnemonic == 'call':
            pc = i.address+i.size-1
            (edge,) = [(pad, act) for lo, hi, pad, act in sites if lo <= pc < hi]
            edges.append(edge)
    return edges


table = read(0x23fd5c, 52)
print('LSDA', table.hex())
for site in decode(table):
    print('interval', *map(hex, site))
none = (0, 0)
nested = (0x28aa368, 1)
expected = [none, (0x28aa353, 0), none, none, (0x28aa344, 0), none, nested, nested, none, none]
assert dispatch(table) == expected
for ins, edge in zip([i for i in caller.values() if i.mnemonic == 'call'], expected):
    print('call', hex(ins.address), ins.bytes.hex(), ins.op_str, 'pad/action', *map(hex, edge))
for pad in (0x28aa353, 0x28aa344):
    pc = pad
    path = []
    while pc != 0x28aa363 and len(path) < 6:
        i = caller[pc]
        path.append((i.mnemonic, i.op_str))
        pc = i.operands[0].imm if i.mnemonic == 'jmp' else pc+i.size
    print('path', hex(pad), path)
    assert pc == 0x28aa363 and path == [
        ('mov', 'rbx, rax'), ('lea', 'rdi, [rsp + 0x48]'), ('call', '0x246e3a0'),
        *([('jmp', '0x28aa360')] if pad == 0x28aa344 else []), ('mov', 'rdi, rbx')]
plt = read(0x63f0a50, 16)
assert plt[:2] == b'\xff\x25'
got = 0x63f0a56+struct.unpack_from('<i', plt, 2)[0]
rel = elf.get_section_by_name('.rela.plt')
(r,) = [r for r in rel.iter_relocations() if r['r_offset'] == got]
symbol = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
assert symbol.name == '_Unwind_Resume' and r['r_info_type'] == 7 and r['r_addend'] == 0
print('resume', plt.hex(), hex(got), symbol.name, r.entry)
(r,) = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == 0x64df4c0]
assert (r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, 0x1680cab)
print('panic_in_cleanup', r.entry, read(0x1680cab, 20).hex())
for old, new in [('8306','f405'), ('f405','8306'), ('980601','980600'), ('980601','830601')]:
    mutant = table.replace(bytes.fromhex(old), bytes.fromhex(new))
    assert dispatch(mutant) != expected
    print('rejected', old, new)
