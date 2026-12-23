"""Predict the cold tail from two sibling quicksort FDEs, then link both bodies."""
import runpy
import struct
import subprocess
from pathlib import Path

env = runpy.run_path(str(Path(__file__).resolve().parent.parent/'descending-pivot-88/link.py'))
md, node, quick, pivot, drift, rebuilt, place, measure, unique = [
    env[k] for k in 'md node quick pivot drift rebuilt place measure unique'.split()]
body = env['helpers']['inputs']()
data = node.read_bytes()
lines = env['dynamic']()
small = 0x2edb8d0


def sibling(va, size):
    code = body(va,size)
    refs = []
    for i in md.disasm(code,va):
        if i.address < va+size-47 or 'rip' not in i.op_str:
            continue
        dest = i.address+i.size+i.disp
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, hex(dest))
        refs.append(dest)
    return refs


def section(obj, name):
    # Read the named PROGBITS section without applying relocations.
    table = subprocess.check_output(['readelf','-WS',obj],text=True)
    row, = [s.split(']',1)[1].split() for s in table.splitlines()
            if '] ' + name + ' ' in s]
    assert row[1] == 'PROGBITS'
    off, n = (int(v,16) for v in row[3:5])
    return obj.read_bytes()[off:off+n]


def check_locations(obj, rel):
    source = section(obj,'.rodata.str1.1').split(bytes(1))[0]
    assert source.endswith(b'/library/core/src/slice/sort/stable/quicksort.rs')
    records = subprocess.check_output(['readelf','-Wr',obj],text=True)
    for n, dest in ((7,loc1),(9,loc2)):
        name = rel[n]['symbol']
        group = records.split("'.rela"+name+"'")[1].split('\n\n')[0]
        assert 'contains 1 entry' in group and 'R_X86_64_64' in group
        assert group.splitlines()[-1].split()[0] == '0'*16 and '.rodata.str1.1 + 0' in group
        line, = [s for s in lines if s.startswith(f'{dest:016x} ') and 'RELATIVE' in s]
        ptr = int(line.split()[-1],16)
        record = section(obj,name)
        print(line, source.decode(), record.hex())
        assert data[ptr:ptr+len(source)] == source
        assert record == data[dest-8192:dest-8192+24]
        assert struct.unpack_from('<Q',record,8)[0] == len(source)
    assert section(obj,rel[6]['symbol']) == data[msg:msg+9] == b'mid > len'


left = sibling(0x2ef15c0,1466)
right = sibling(0x2ef22f0,1710)
assert left == right
msg, loc1, fmt, loc2, fail = left
assert fmt == unique(lines,'R_X86_64_RELATIVE','1680e80')
assert fail == unique(lines,'R_X86_64_RELATIVE','16817e0')
assert loc2 == loc1+24
slot = unique(lines,'R_X86_64_RELATIVE',f'{quick:x}')
panic = unique(lines,'R_X86_64_RELATIVE','1686060')
memcpy, = [int(s.split()[0],16) for s in lines
           if 'R_X86_64_GLOB_DAT' in s and ' memcpy@' in s]
plt = subprocess.check_output(['objdump','-d','-j','.plt',node],text=True)
resume, = [int(line.split()[0],16) for line in plt.splitlines()
           if '<_Unwind_Resume@plt>:' in line]
s = rebuilt(small)
probes = []
for units in (5,8):
    folder = Path('work/i11389/float-replay') / f'u{units}-none'
    (obj, _, pair), = [item for item in env['build'](folder,'12sort_float88') if len(item[2][0]) == 1897 and '9quicksort9quicksort' in item[1]]
    print(units, env['sha'](obj.read_bytes()), env['sha'](pair[0]))
    check_locations(obj,pair[1])
    probes.append(pair)
q, alternate = probes
assert q[0] == alternate[0]
m = ('memcpy',9,memcpy)
four = ('12sort4_stable',4,0x2ed9910)
assert rebuilt(0x2ed9910) == (body(0x2ed9910,573),[])
a = place(small,s,[four,four,('panic_on_ord_violation',9,panic),m,('_Unwind_Resume',4,resume)])
bindings = [('small_sort_general',4,small),('median3_rec',4,pivot),m,
            ('9quicksort9quicksort',9,slot),m,('5drift4sort',4,drift),
            ('.rodata.',2,msg),('.data.rel.ro.',2,loc1),('panic_fmt',9,fmt),
            ('.data.rel.ro.',2,loc2),('slice_index_fail',9,fail)]
b = place(quick,q,bindings)
assert place(quick,alternate,bindings) == b
bindings[7], bindings[9] = bindings[9], bindings[7]
wrong = place(quick,q,bindings)
assert wrong != b
print('swapped panic locations differ at', [i for i in range(len(b)) if b[i]!=wrong[i]])
measure(body,small,s,a)
measure(body,quick,q,b)
