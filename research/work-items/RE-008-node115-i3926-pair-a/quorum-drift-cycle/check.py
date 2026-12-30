# SPDX-License-Identifier: MIT
"""Follow the large voter sort across ThinLTO archive members."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

with contextlib.redirect_stdout(io.StringIO()) as log:
    g=runpy.run_path(str(Path(__file__).parent.parent/'quorum-grow-link/check.py'))
assert log.getvalue()==(Path(__file__).parent.parent/'quorum-grow-link/trace.log').read_text(encoding="utf-8")
wide=g['wide']
refs,read,compare,edge,resolve=(wide[k] for k in ('refs','read','compare','edge','resolve'))
print('RE-008 #3926 Linux x86-64',wide['ctx']['digest'])
archives=[g['w']/run/'grow/libvote.a' for run in 'ab']
members=subprocess.check_output(['ar','t',archives[0]],text=True).splitlines()
base=[n for n in members if n.startswith('libvote.libbase.base.')]
assert len(base)==8
for name in base:
    a,b=[subprocess.check_output(['ar','p',ar,name]) for ar in archives]
    assert a==b
    print('both',name,g['sha'](a))
    wide['objects'].append(wide['ELFFile'](io.BytesIO(a)))


def indirect(pair,field,role):
    obj,sec=pair
    (name,)=[n for i,k,n,a in refs(obj,sec.name) if (i,k,a)==(field,9,-4)]
    assert role in name and sec.data()[field-2:field]==b'\xff\x15'
    print('indirect',hex(field),name)
    return name


outer=resolve(indirect(g['projection'],0x652,'driftsort_main'))
wide['frame'](0x4f3cef0,326)
assert outer[1].data_size==317
print('extent mismatch',317,outer[1].data().hex(),326,read(0x4f3cef0,326).hex())
wide['call'](0x4f3cfb0,0x4f67a40)
drift_name=edge(outer,0xdf,'drift4sort')
drift=resolve(drift_name)
quick_name=indirect(drift,0x18d,'quicksort')
quick=resolve(quick_name)
assert edge(quick,0x55e,'drift4sort')==drift_name
assert indirect(quick,0x348,'quicksort')==quick_name
wide['call'](0x4e77b4d,0x4f67a40)
fields=[]
for offsets,name,dst in [([0x18d,0x4a1,0x517,0x6cd],quick_name,0x64eb418),
                         ([0x1d1,0x24e,0x28e,0x5b6,0x61d],'memcmp',0x64dfb50),
                         ([0x3ce,0x583],'memcpy',0x64df508)]:
    fields.extend((i,9,name,dst) for i in offsets)
# Drift's object FDE is four bytes longer. Keep both records unmodified.
obj,sec=drift
va=0x4f67a40
f,target=wide['frame'](va,1763)
raw=sec.data()
assert len(raw)==1763
linked=bytearray(raw)
for (off,k,n,a),(field,kind,name,cell) in zip(refs(obj,sec.name),sorted(fields),strict=True):
    assert (off,k,n,a)==(field,kind,name,-4)
    struct.pack_into('<i',linked,off,cell+a-va-off)
    print('field',hex(va+off),k,n,a,hex(cell))
body=read(va,len(raw))
assert linked==body
print('raw',sum(x==y for x,y in zip(raw,body)),raw.hex())
print('placed',len(body),g['sha'](body),body.hex())
for i in range(len(body)):
    changed=linked.copy()
    changed[i]^=1
    assert changed!=body
print('rejected',len(body),'single byte flips')
frames=obj.get_section_by_name('.eh_frame').data()
rels=list(refs(obj,'.eh_frame'))
(pos,)=[i-8 for i,k,n,a in rels if (k,n,a)==(2,sec.name,0)]
src=frames[pos:pos+4+wide['ctx']['u32'](frames,pos)]
assert len(src)==80 and len(target)==76
assert [r for r in rels if pos<=r[0]<pos+80]==[(pos+8,2,sec.name,0)]
cie=wide['ctx']['eh']
start=pos+4-wide['ctx']['u32'](frames,pos+4)
assert frames[start:start+24]==read(cie,24)
assert struct.unpack_from('<Ii',target,4)==(f+4-cie,va-f-8)
assert src[12:76]==target[12:] and src[76:]==bytes(4)
print('FDE mismatch',src.hex(),target.hex(),'four extra DW_CFA_nop bytes')
fields=[(0x41,4,'small_sort_general_with_scratch',0x54230d0),
        (0x112,4,'median3_rec',0x4e65cd0),(0x348,9,quick_name,0x64eb418),
        (0x55e,4,drift_name,0x4f67a40),(0x58e,2,'.rodata',0x91885c),
        (0x595,2,'.data.rel.ro',0x649db48),(0x5a0,9,'panic_fmt',0x64df6b8),
        (0x5a7,2,'.data.rel.ro',0x649db60),(0x5b3,9,'slice_index_fail',0x64df570)]
fields.extend((i,9,'memcmp',0x64dfb50) for i in [0xb3,0xe8,0x16a,0x1d0,0x3c0])
fields.extend((i,9,'memcpy',0x64df508) for i in [0x256,0x456])
obj,sec=quick
va=0x4e775f0
f,target=wide['frame'](va,1463)
raw=sec.data()
body=read(va,1463)
assert len(raw)==len(body)
linked=bytearray(raw)
for (off,k,n,a),(field,kind,name,addr) in zip(refs(obj,sec.name),sorted(fields),strict=True):
    assert (off,k,a)==(field,kind,-4) and name in n
    struct.pack_into('<i',linked,off,addr+a-va-off)
    print('field',hex(va+off),k,n,a,hex(addr))
diff=[i for i in range(len(raw)) if linked[i]!=body[i]]
print('raw',sum(x==y for x,y in zip(raw,body)),raw.hex())
print('target',body.hex())
print('placed',len(raw)-len(diff),linked.hex())
print('mismatch offsets',diff)
obj,sec=quick
for off,k,n,a in refs(obj,sec.name):
    if k!=2:
        continue
    if off==0x58e:
        assert obj.get_section_by_name(n).data()==read(0x91885c,9)==b'mid > len'
        continue
    record,path=wide['prior']['location'](obj,n)
    loc={0x595:0x649db48,0x5a7:0x649db60}[off]
    assert record==read(loc,24) and record!=read(0x649db48+0x649db60-loc,24)
    assert path==read(0x440d59,len(path))
    print('location',hex(loc),record.hex(),path)
slots={0x64e4df8:0x4f3cef0,0x64eb418:0x4e775f0,0x649db48:0x440d59,
       0x649db60:0x440d59,0x64df6b8:0x1680e80,0x64df570:0x16817e0,
       0x64dfb50:'memcmp',0x64df508:'memcpy'}
elf=wide['elf']
dyn=elf.get_section_by_name('.dynsym')
for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
    cell=r['r_offset']
    if cell in slots:
        dst=slots.pop(cell)
        if isinstance(dst,str):
            assert r['r_info_type']==6 and dyn.get_symbol(r['r_info_sym']).name==dst and r['r_addend']==0
        else:
            assert r['r_info']==8 and r['r_addend']==dst
        print(hex(cell),dst,struct.pack('<QQq',cell,r['r_info'],r['r_addend']).hex())
assert not slots

# The source still reloads an extra register at the median call.
assert (len(diff),diff[:3],diff[-1])==(147,[218,248,265],415)
assert raw[0x109:0x111]==bytes.fromhex('4c8b8424c0000000')
assert raw[0x100:0x109]==body[0x100:0x109]
assert raw[0x116:0x119]==body[0x10e:0x111]
wide['call'](va+0x109,0x4e65cd0)
assert linked[0x1a0:]==body[0x1a0:]
print('median source load',raw[0x109:0x111].hex(),'rejoined suffix',len(body)-0x1a0)
