"""Static RE-012 #3911 counter metadata, Linux #115."""
from io import BytesIO
from pathlib import Path
from struct import pack, unpack_from, iter_unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'counter-thin'))
from compare import base, build, counter, ELFFile

sec = base['section']
digest = base['digest']
prefix = '/home/ubuntu/hl/code_Mainnet/z_vendor/lz4_flex'
flags = ['--remap-path-prefix=lz4_flex-0.11.6='+prefix]
raw = build(extra=flags)
assert raw == build(extra=flags)
print('two identical remapped objects', digest(raw))
obj = ELFFile(BytesIO(raw))
sym = obj.get_section_by_name('.symtab').get_symbol
body, = [s for s in obj.iter_sections() if s.name.startswith('.text.')
         and '16count_same_bytes17h' in s.name]
assert digest(body.data()) == 'ca63f0313932e436c52386080ef5e82d0a49002f2150926ef299bd079ce00ccd'
pc = counter
target = base['code'](pc, 385)
assert len(body.data()) == len(target)
print('counter', hex(pc), digest(target))


def compare(label, addr, src, placed, actual):
    assert placed == actual and len(src) == len(actual)
    for i in range(len(actual)):
        bad = bytearray(placed)
        bad[i] ^= 1
        assert bad != actual
    print(label, hex(addr), sum(x == y for x,y in zip(src,actual)),
          len(actual), src.hex(), placed.hex())
    return len(actual)


frames = obj.get_section_by_name('.eh_frame').data()
rel, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
        if obj.get_section(sym(r['r_info_sym'])['st_shndx']).name == body.name]
assert (rel['r_info_type'], rel['r_addend'], sym(rel['r_info_sym'])['st_value']) == (2,0,0)
off = rel['r_offset']-8
size, back, zero, extent = unpack_from('<IIII', frames, off)
assert (back, zero, extent) == (off+4,0,len(target))
src = frames[off:off+size+4]
eh = sec('.eh_frame')
cie = eh['sh_addr']
va = base['fde'][pc]
assert frames[:24] == eh.data()[:24] and unpack_from('<I',frames)[0] == 20
actual = eh.data()[va-cie:va-cie+len(src)]


def place(c, p):
    return src[:4]+pack('<Ii',va+4-c,p-va-8)+src[12:]


assert place(cie+1,pc) != actual and place(cie,pc+1) != actual
print('shared CIE', hex(cie), frames[:24].hex(), 'object FDE offset', hex(off))
total = compare('FDE',va,src,place(cie,pc),actual)
data = sec('.data.rel.ro')
storage = data.data()
ro = sec('.rodata')
literal = ro.data()
wanted = {}
out = bytearray(body.data())
for r in obj.get_section_by_name('.rela'+body.name).iter_relocations():
    pos = r['r_offset']
    assert r['r_addend'] == -4 and out[pos:pos+4] == bytes(4)
    if r['r_info_type'] == 9:
        _, dst, _ = base['resolve'](obj,r)
    else:
        s = sym(r['r_info_sym'])
        assert r['r_info_type'] == 2 and s['st_value'] == 0
        loc = obj.get_section(s['st_shndx'])
        record = loc.data()
        length,line,col = unpack_from('<QII', record, 8)
        assert len(record) == 24 and record[:8] == bytes(8)
        ptr, = obj.get_section_by_name('.rela'+loc.name).iter_relocations()
        assert (ptr['r_offset'],ptr['r_info_type']) == (0,1)
        name = sym(ptr['r_info_sym'])
        start = name['st_value']+ptr['r_addend']
        path = obj.get_section(name['st_shndx']).data()[start:start+length+1]
        assert path == (prefix+'/src/block/compress.rs').encode()+b'\0'
        assert literal.count(path) == 1
        path_va = ro['sh_addr']+literal.index(path)
        dst, = base['locations'][('block/compress.rs',line,col)]
        assert dst not in wanted
        wanted[dst] = path_va
        i = dst-data['sh_addr']
        assert 0 <= i <= len(storage)-24
        print('PC32',hex(pc+pos),line,col,hex(path_va))
        total += compare('location',dst,record,record,storage[i:i+24])
    out[pos:pos+4] = pack('<i',dst-4-pc-pos)
assert out == target and len(wanted) == 5
rela = sec('.rela.dyn')
seen = set()
for i,(dst,kind,addend) in enumerate(iter_unpack('<QQq',rela.data())):
    if dst in wanted:
        assert dst not in seen
        seen.add(dst)
        expected = pack('<QQq',dst,8,wanted[dst])
        assert pack('<QQq',dst,8,wanted[dst]+1) != pack('<QQq',dst,kind,addend)
        total += compare('RELATIVE',rela['sh_addr']+24*i,expected,expected,
                         pack('<QQq',dst,kind,addend))
assert seen == wanted.keys()
print('shared path',hex(path_va),path.hex())
print('metadata bytes and rejected flips',total,'bad FDE addresses 2, bad addends 5')
