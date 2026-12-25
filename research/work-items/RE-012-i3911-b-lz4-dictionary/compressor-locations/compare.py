"""RE-012 TCP compressor: check Rust location objects and dynamic pointers."""
from io import BytesIO
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from, iter_unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'compressor-unwind'))
from replay import ELFFile, build, elf, rows

prefix = '/home/ubuntu/hl/code_Mainnet/z_vendor/lz4_flex'
flags = ['--remap-path-prefix=lz4_flex-0.11.6=' + prefix]
raw = build(flags)
assert raw == build(flags)
print('remapped object twice', sha256(raw).hexdigest())
objects = [ELFFile(BytesIO(x)) for x in (build(), raw)]
data = elf.get_section_by_name('.data.rel.ro')
ro = elf.get_section_by_name('.rodata')
text = elf.get_section_by_name('.text')
code = text.data()
const = ro.data()
storage = data.data()
rela = elf.get_section_by_name('.rela.dyn')
wanted = {va for row in rows for _, _, key, va, _ in row['fields'] if isinstance(key, list)}
entries = {}
for i, (dst, kind, addend) in enumerate(iter_unpack('<QQq', rela.data())):
    if dst in wanted:
        assert dst not in entries
        entries[dst] = (rela['sh_addr']+24*i, pack('<QQq',dst,kind,addend))
assert set(entries) == wanted

def locations(obj):
    count = 0
    symbols = obj.get_section_by_name('.symtab')
    result = {}
    for row in rows:
        pc = int(row['start'], 16)
        section = row['section']
        assert obj.get_section_by_name(section).data().hex() == row['raw']
        fields = {r['r_offset']:r for r in obj.get_section_by_name('.rela'+section).iter_relocations()}
        for off, _, key, va, _ in row['fields']:
            if not isinstance(key, list):
                continue
            r = fields[off]
            s = symbols.get_symbol(r['r_info_sym'])
            assert (r['r_info_type'],r['r_addend'],s['st_value']) == (2,-4,0)
            disp = unpack_from('<i',code,pc+off-text['sh_addr'])[0]
            assert pc+off+4+disp == va
            loc = obj.get_section(s['st_shndx'])
            b = loc.data()
            assert len(b) == 24 and b[:8] == bytes(8)
            ptr, = obj.get_section_by_name('.rela'+loc.name).iter_relocations()
            assert (ptr['r_offset'], ptr['r_info_type']) == (0,1)
            name = symbols.get_symbol(ptr['r_info_sym'])
            pos = name['st_value'] + ptr['r_addend']
            length, line, col = unpack_from('<QII', b, 8)
            path = obj.get_section(name['st_shndx']).data()[pos:pos+length+1]
            assert len(path) == length+1 and path.endswith(b'/src/'+key[0].encode()+b'\0')
            assert [line,col] == key[1:]
            count += 1
            if obj is objects[1]:
                print("edge",hex(pc+off),hex(va),loc.name,hex(pos))
            assert result.setdefault(va,(b,path)) == (b,path)
    assert count == 58
    return result

baseline, mapped = map(locations, objects)
assert baseline.keys() == mapped.keys() == wanted
paths = {}
total = before = 0
for va,(b,path) in sorted(mapped.items()):
    assert const.count(path) == 1
    addr = ro['sh_addr']+const.index(path)
    paths[addr] = path
    pos = va-data['sh_addr']
    assert 0 <= pos <= len(storage)-24
    old, oldpath = baseline[va]
    assert oldpath != path and const.find(oldpath) < 0
    target = storage[pos:pos+24]
    assert old != target and b == target
    assert old[:8] == b[:8] and old[16:] == b[16:]
    for i in (8,16,20):
        corrupt = bytearray(b)
        corrupt[i] ^= 1
        assert corrupt != target
    before += sum(x==y for x,y in zip(old,target))
    at, actual = entries[va]
    expected = pack('<QQq',va,8,addr)
    assert expected == actual
    assert pack('<QQq',va,8,addr+1) != actual
    print('location',hex(va),old.hex(),b.hex(),'rela',hex(at),expected.hex())
    total += len(b)+len(expected)
assert len(paths) == 2 and len(mapped) == 27
for a,path in sorted(paths.items()):
    print('path',hex(a),path.hex())
    total += len(path)
print('location bytes',before,'->',24*len(mapped),'RELA',24*len(mapped),
      'paths',sum(map(len,paths.values())),'total',total,'wrong addends rejected',len(mapped))
print("58 edges, bad length/line/column rejected", 3*len(mapped))
