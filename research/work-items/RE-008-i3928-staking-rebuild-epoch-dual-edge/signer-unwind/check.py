"""MIT. Static RE-008 signer archive unwind comparison on Linux x86-64."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
prior = here.parent / 'signer-nested-drops'
with contextlib.redirect_stdout(io.StringIO()) as log:
    w = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
v = w['v']
node = v['node']
frames = node.fdes()
print('RE-008 #3928 #115', v['old']['DIGEST'])
print(frames)
names = v['names'][:]
for fragment in ['std..io..error..Error', 'node115_error_drop..tm..T']:
    name, = {r[3] for r in v['body'](names[3])[1] if fragment in r[3]}
    names.append(name)

def word(data, at):
    return struct.unpack_from('<i', data, at)[0]

def record(data, at):
    length = 4 + word(data, at)
    raw = data[at:at+length]
    assert len(raw) == length >= 16
    return raw

def target(at):
    return node.read(at, 4 + word(node.read(at, 4), 0))

def compare(kind, addr, source, actual, expected):
    print(kind, hex(addr), 'object', source.hex(), 'node', actual.hex())
    assert expected == actual and actual[:-1] != expected
    assert all(w['changed'](actual, i) != expected for i in range(len(actual)))

def uleb(data, pos):
    value = 0
    for shift in range(0, 35, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('overlong LSDA field')

tables = dict(iterator=0x2cad30, drop=0x2bc3e0, io_error=0x2bc490, nested=0x2bc894)
for (label, (a, size)), name in zip(v['ranges'].items(), names, strict=True):
    elf = v['body'](name)[2]
    data = elf.get_section_by_name('.eh_frame').data()
    rs = v['relocs'](elf, '.eh_frame')
    field, = [p for p,k,b,s in rs if (k,b,s)==(2,0,name)]
    off = field - 8
    raw = record(data, off)
    base = off + 4 - word(raw, 4)
    cie = record(data, base)
    f = int(frames[a]['fde_va'], 16)
    c = 0x103d604 if label in tables else 0xca6ed8
    print(label, name, 'object FDE/CIE offsets', hex(off), hex(base))
    expected = bytearray(raw)
    assert word(raw, 8) == 0 and word(raw, 12) == size
    struct.pack_into('<ii', expected, 4, f+4-c, a-f-8)
    personality = bytearray(cie)
    fields = [(field, 2, 0, name)]
    common = []
    if label in tables:
        assert raw[16:21] == bytes([4,0,0,0,0])
        assert cie[18:25] == bytes.fromhex('9b000000001b1b')
        common.append((base+19,2,0,'DW.ref.rust_eh_personality'))
        assert v['relocs'](elf,'.data.DW.ref.rust_eh_personality') == [(0,1,0,'rust_eh_personality')]
        assert node.relative(0x64efa28) == 0x5cad7b0
        struct.pack_into('<i', personality, 19, 0x64efa28-c-19)
        print('DW.ref.rust_eh_personality -> 0x64efa28 RELATIVE -> 0x5cad7b0')
        section = '.gcc_except_table.' + name
        fields.append((off+17,2,0,section))
        addr = tables[label]
        struct.pack_into('<i', expected, 17, addr-f-17)
        ls = elf.get_section_by_name(section).data()
        assert not v['relocs'](elf, section)
        compare('LSDA', addr, ls, node.read(addr,len(ls)), ls)
        assert ls[:3] == bytes.fromhex('ffff01')
        length, pos = uleb(ls, 3)
        end = pos + length
        starts = {i.address-a for i in w['md'].disasm(node.read(a,size),a)} | {size}
        last = 0
        while pos < end:
            start, pos = uleb(ls, pos)
            span, pos = uleb(ls, pos)
            pad, pos = uleb(ls, pos)
            action, pos = uleb(ls, pos)
            assert last <= start and span and action == 0
            last = start + span
            assert {start,last,pad} <= starts
            print('range', hex(a+start), hex(a+last), 'cleanup', hex(a+pad) if pad else 'none')
        assert pos == end and not any(ls[end:])
    else:
        assert raw[16] == 0
    assert [r for r in rs if off <= r[0] < off+len(raw)] == fields
    assert [r for r in rs if base <= r[0] < base+len(cie)] == common
    print('RELA', common, fields)
    compare('CIE', c, cie, target(c), personality)
    if label == 'iterator':
        assert len(raw) == 44 and len(target(f)) == 40 and raw[-4:] == bytes(4)
        print('extent mismatch 44 vs 40, last four DW_CFA_nop omitted for instruction comparison only')
        del expected[-4:]
        struct.pack_into('<I', expected, 0, 36)
    compare('FDE', f, raw, target(f), expected)
print('PASS 5/6 equal-length FDEs after placement, 1 extent mismatch, 2 CIEs, 4 raw LSDAs')
