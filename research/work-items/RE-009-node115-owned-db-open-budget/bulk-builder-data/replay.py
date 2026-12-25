"""RE-009 #3910. Follow the rebuilt map's bulk_push and its local data."""
import runpy
import struct
import tempfile
from pathlib import Path

assert __debug__
base = Path('research/work-items/RE-009-node115-owned-db-open-budget')
p = runpy.run_path(str(base/'pair-collector/replay.py'))
f = p['f']
table = runpy.run_path(str(base/'pair-reserve/replay.py'))['table']
a = 0x5c3f1b0
messages = {1966: 0x9443c6, 1991: 0x9443df, 2034: 0x4585c0}
locations = {1973: 0x64c0e40, 1998: 0x64c0e88, 2041: 0x64c0e58, 2079: 0x64c0e70}
imports = {'memmove': 0x64df568, 'memcpy': 0x64df508, 'bcmp': 0x64df9f8}
f.external.update({'handle_alloc_error': 0x64df490, '9panicking5panic': 0x64df730})
f.resolved.update({0x64df490: 0x141e251, 0x64df730: 0x1680e60})
f.report()
rows = f.r['output']('readelf','-Wr',f.r['node']).splitlines()
for name, va in imports.items():
    line, = [x for x in rows if x.startswith(f'{va:016x} ')]
    assert 'R_X86_64_GLOB_DAT' in line and ' '+name+'@GLIBC_' in line and line.endswith(' + 0')
    print(line)
del rows


def compare(va, data, bias=0):
    original = f.raw[va-bias:va-bias+len(data)]
    assert data == original
    for k in range(len(data)):
        bad = bytearray(data)
        bad[k] ^= 1
        assert bad != original
    print('data', hex(va), data.hex(), 'rejected', len(data))


def section(elf, rel):
    sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
    assert sym['st_value'] == 0
    return elf.get_section(sym['st_shndx'])


def location(elf, sec, va):
    data = sec.data()
    compare(va, data, 0x2000)
    zero, n, line, col = struct.unpack('<QQII', data)
    pointer, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert zero == pointer['r_offset'] == pointer['r_addend'] == 0
    assert pointer['r_info_type'] == 1 and f.slots[va] == 0x4344f8
    path = section(elf, pointer).data()
    assert n == 91 and path[n:] == b'\0'
    compare(f.slots[va], path[:n])
    print('RELATIVE', hex(va), hex(f.slots[va]), path[:n].decode(), line, col)


def builder(elf, sec):
    target = f.extent(a)
    body = sec.data()
    assert len(body) == len(target) == 2168
    print('object', sec.name, f.sha(body), body.hex())
    for v, i in f.disasm(a).items():
        print(f'{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    placed = bytearray(body)
    offsets = []
    releases = []
    for rel in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        k = rel['r_offset']
        sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
        kind = rel['r_info_type']
        assert rel['r_addend'] == -4 and body[k:k+4] == bytes(4)
        if kind == 2:
            data = section(elf, rel)
            if k in messages:
                dest = messages[k]
                compare(dest, data.data())
                print(data.data().decode())
            else:
                dest = locations[k]
                location(elf, data, dest)
        elif kind == 4 and not sym.name:
            glue = section(elf, rel)
            assert 'DedupSortedIter' in glue.name and 'drop_in_place' in glue.name
            releases.append(glue.name)
            dest = 0x5c3f100
        elif kind == 4:
            assert sym.name == '_Unwind_Resume'
            dest = 0x63f0a50
        else:
            assert kind == 9
            if sym.name in imports:
                dest = imports[sym.name]
            else:
                dest, = [v for name,v in f.external.items() if name in sym.name]
                assert dest in f.resolved
        print('reloc', k, kind, sym.name or section(elf, rel).name, -4, hex(dest))
        struct.pack_into('<i', placed, k, dest-a-k-4)
        offsets.append(k)
    assert len(offsets) == 32 and (messages.keys() | locations.keys()) <= set(offsets)
    assert len(releases) == 2 and releases[0] == releases[1]
    wrong = placed.copy()
    wrong[1973:1977] = struct.pack('<i', locations[1998]-a-1973-4)
    assert wrong != target
    print('rejected swapped panic location at 1973')
    diff = [k for k,(x,y) in enumerate(zip(body,target)) if x != y]
    print('raw differences', diff)
    assert placed == target
    for k in offsets+[0,2167]:
        bad = placed.copy()
        bad[k] ^= 1
        assert bad != target
    print('VA', hex(a), 'raw', len(body)-len(diff), 'linked', len(body), 'rejected', 34)
    table(elf, sec, a, 52)
    f.link(elf, glue, 0x5c3f100)


call = f.disasm(0x5c409d0)[0x5c40ac9]
assert call.mnemonic == 'call' and call.operands[0].imm == a
print(hex(call.address),call.bytes.hex(),call.mnemonic,call.op_str)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    sections = list(p['build'](Path(tmp)))
    outer, = [(e,s) for e,s in sections if '_ZN136_' in s.name]
    builder(*p['child'](*outer, 'append178', sections))
