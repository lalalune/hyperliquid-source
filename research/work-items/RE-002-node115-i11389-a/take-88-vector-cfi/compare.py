"""Compare unwind records of both same-symbol Output vector candidates."""
from pathlib import Path
from contextlib import redirect_stdout
import io
import runpy
import struct
import tempfile

prior = Path(__file__).resolve().parent.parent / 'take-88-vector-pad'
log = io.StringIO()
with redirect_stdout(log):
    model = runpy.run_path(str(prior / 'trace.py'))
assert log.getvalue() == (prior / 'offline.log').read_text(encoding="utf-8")
s, r, e = (model[k] for k in ('s', 'r', 'e'))
elf, va = s['elf'], model['vec']
print('node', s['sha'](elf), 'pad replay', s['sha'](log.getvalue().encode()))
row = model['frames'][va]
print(row)
fv, cv, lv = (int(row[k],16) for k in ('fde_va','cie_va','lsda_va'))
slot = 0x64efa28
binding, = [x.split() for x in s['lines'] if 'R_X86_64_RELATIVE' in x
            and int(x.split()[0],16) == slot]
print(binding)
assert binding[-1] == '5cad7b0'


def word(data, i):
    return struct.unpack_from('<I', data, i)[0]


def record(data, i):
    return data[i:i+4+word(data,i)]


def place(at, raw, fields):
    result = bytearray(raw)
    for i, value in fields:
        struct.pack_into('<i', result, i, value)
        assert raw[i:i+4] != result[i:i+4]
    target = elf[at:at+len(raw)]
    print(hex(at), 'raw', raw.hex(), 'fields', fields, 'placed', result.hex(),
          'target', target.hex(), 'raw equal', sum(x==y for x,y in zip(raw,target)))
    assert result == target
    for i in range(len(raw)):
        result[i] ^= 1
        assert result != target
        result[i] ^= 1
    print('omissions',len(fields),'flips',len(raw))
    return bytes(result)


def compare(item):
    obj, name, (code, rels) = item
    print(obj.name, s['sha'](obj.read_bytes()), name, s['sha'](code))
    assert len(code) == int(row['size']) == 92
    assert s['section'](obj,'.text.'+name) == code
    text = s['read'](obj,'-WS')
    sec, = [line.split(']')[1].split() for line in text.splitlines() if '] .eh_frame ' in line]
    assert sec[1] == 'X86_64_UNWIND'
    start, size = (int(x,16) for x in sec[3:5])
    data = obj.read_bytes()[start:start+size]
    listing = s['read'](obj,'-Wr').split("'.rela.eh_frame'")[1].split('\n\n')[0]
    rel = {int(t[0],16): t[2:] for t in map(str.split,listing.splitlines()[2:])}
    pos, = [i-8 for i,t in rel.items() if t[2] == '.text.'+name]
    cie = pos+4-word(data,pos+4)
    fde, common = record(data,pos), record(data,cie)
    assert len(fde)==len(record(elf,fv)) and len(common)==len(record(elf,cv))
    assert word(common,4)==0 and word(fde,12)==len(code) and fde[16]==4
    expected = {cie+19:'DW.ref.rust_eh_personality', pos+8:'.text.'+name,
                pos+17:'.gcc_except_table.'+name}
    assert {i for i in rel if pos<=i<pos+len(fde) or cie<=i<cie+len(common)} == set(expected)
    for i,symbol in expected.items():
        print(hex(i),rel[i])
        assert rel[i] == ['R_X86_64_PC32','0000000000000000',symbol,'+','0']
        assert word(data,i)==0
    table = s['section'](obj,expected[pos+17])
    assert len(table)==12
    offset = 0xb9ea40
    assert elf[offset:offset+4].hex()=='011b033b'
    entry = offset+12+8*int(row['unwind_index'])
    placed = (place(cv,common,[(19,slot-cv-19)]),
              place(fv,fde,[(4,fv+4-cv),(8,va-fv-8),(17,lv-fv-17)]),
              place(lv,table,[]), place(entry,bytes(8),[(0,va-offset),(4,fv-offset)]))
    assert record(elf,fv)[17:21] != struct.pack('<i',lv+1-fv-17)
    fixed = e['place'](va,(code,rels),[(rels[0]['symbol'],4,s['slice_va']),
            s['release'],s['release'],model['resume']])
    diff = [i for i,b in enumerate(fixed) if b!=elf[va-4096+i]]
    print('code',fixed.hex(),'different offsets',diff)
    return placed,diff


def build(tmp):
    items = r['build'](tmp,4,model['src'])
    left,right = sorted(x for x in items if '53drop_in_place' in x[1] and 'Output' in x[1])
    assert left[1]==right[1] and left[2][1]==right[2][1]
    a,b = compare(left),compare(right)
    assert a[0]==b[0] and a[1]==[7,26,60,63,86] and b[1]==[]
    return a,b


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert build(a)==build(b)
print('both unwind matches, only CGU 3 matches code')
