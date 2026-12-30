# SPDX-License-Identifier: MIT
"""Match the voted set builder, data and exception handling from the same archive."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

with contextlib.redirect_stdout(io.StringIO()) as log:
    grow = runpy.run_path(str(Path(__file__).parent.parent/'quorum-grow-link/check.py'))
assert log.getvalue()==(Path(__file__).parent.parent/'quorum-grow-link/trace.log').read_text(encoding="utf-8")
wide = grow['wide']
ctx, read, refs, elf = (wide[k] for k in ('ctx','read','refs','elf'))
print('RE-008 #3926 node115 Linux x86-64',ctx['digest'])
wide['call'](0x22be369,0x1cdcdb0)
pair = wide['resolve'](wide['edge'](grow['projection'],0x5a9,'bulk_push'))
obj, sec = pair
base = 0x1cdcdb0
f, target = wide['frame'](base,2121)
assert sec.data_size==2121
raw = sec.data()
out = bytearray(raw)
# One relocation per listed instruction operand, including exceptional cleanup.
slots = {
    '_rjem_malloc': (0x64df480,0x6355830),
    '_rjem_sdallocx': (0x64df4a0,0x635de30),
    'handle_alloc_error': (0x64df490,0x141e251),
    'panicking5panic': (0x64df730,0x1680e60),
    'unwrap_failed': (0x64df830,0x1680c10),
    'memcpy': (0x64df508,0),
    'memmove': (0x64df568,0),
}
locations = {0x641fae8:(698,9),0x641fa70:(367,9),0x641fb00:(240,77),0x641fbd8:(1538,13)}
data = {0x79c:0x4585c0,0x7a3:0x641fae8,0x7b7:0x5cd6a8,0x7be:0x641fa70,
        0x7e2:0x641fb00,0x7f1:0x5cd888,0x7f8:0x641fbd8}
rows = list(refs(obj,sec.name))
assert len(rows)==25
for off,k,n,a in rows:
    assert a==-4 and raw[off:off+4]==bytes(4)
    if k==9:
        (dst,) = [cell for key,(cell,_) in slots.items() if key in n]
        assert raw[off-2:off]==b'\xff\x15'
    elif k==4:
        assert n=='_Unwind_Resume' and off==0x843 and raw[off-1]==0xe8
        dst=0x63f0a50
    else:
        assert k==2
        dst=data.pop(off)
        if dst in locations:
            record,path=wide['prior']['location'](obj,n)
            assert path==read(0x4344f8,92) and path.endswith(b'/btree/node.rs\0')
            assert record==read(dst,24)==struct.pack('<QQII',0,91,*locations[dst])
            print('location',hex(dst),record.hex(),path)
        else:
            msg=wide['prior']['data_section'](obj,n).data()
            assert msg.startswith(b'assertion failed') and msg==read(dst,len(msg))
            print('message',hex(dst),msg)
    print('field',hex(base+off),k,n,a,hex(dst))
    struct.pack_into('<i',out,off,dst+a-base-off)
assert not data
body=read(base,len(raw))
print('raw',sum(x==y for x,y in zip(raw,body)),raw.hex())
assert out==body
print('placed',len(out),grow['sha'](out),out.hex())

dynamic = {cell:(8,'',addr) if addr else (6,key,0) for key,(cell,addr) in slots.items()}
dynamic.update({cell:(8,'',0x4344f8) for cell in locations})
dynamic[0x64ee178]=(7,'_Unwind_Resume',0)
dyn=elf.get_section_by_name('.dynsym')
for section in ('.rela.dyn','.rela.plt'):
    for r in elf.get_section_by_name(section).iter_relocations():
        addr=r['r_offset']
        if addr in dynamic:
            actual=r['r_info_type'],dyn.get_symbol(r['r_info_sym']).name,r['r_addend']
            assert actual==dynamic.pop(addr)
            print(section,hex(addr),actual,struct.pack('<QQq',addr,r['r_info'],r['r_addend']).hex())
assert not dynamic
assert read(0x63f0a50,6)==b'\xff\x25'+struct.pack('<i',0x64ee178-0x63f0a56)

frames=obj.get_section_by_name('.eh_frame').data()
rels=list(refs(obj,'.eh_frame'))
(pos,)=[i-8 for i,k,n,a in rels if (k,n,a)==(2,sec.name,0)]
start=pos+4-ctx['u32'](frames,pos+4)
cie=ctx['cleanup']
table_name=sec.name.replace('.text.','.gcc_except_table.')
lsda=0x1c3734
table=obj.get_section_by_name(table_name).data()
assert len(table)==52 and table==read(lsda,len(table))
assert list(refs(obj,'.data.DW.ref.rust_eh_personality'))==[(0,1,'rust_eh_personality',0)]
for p,va,fields in [(start,cie,[(19,'DW.ref.rust_eh_personality',ctx['slot'])]),
                    (pos,f,[(8,sec.name,base),(17,table_name,lsda)])]:
    src=frames[p:p+4+ctx['u32'](frames,p)]
    assert [r for r in rels if p<=r[0]<p+len(src)]==[(p+i,2,n,0) for i,n,_ in fields]
    linked=bytearray(src)
    if p==pos:
        struct.pack_into('<I',linked,4,f+4-cie)
    for i,_,dest in fields:
        struct.pack_into('<i',linked,i,dest-va-i)
    assert linked==read(va,len(src))
    print('frame',hex(va),src.hex(),linked.hex())
    if p==pos:
        assert linked==target
print('LSDA',hex(lsda),table.hex())
for va,blob in [(base,out),(f,target),(lsda,table)]:
    for i in range(len(blob)):
        changed=bytearray(blob)
        changed[i]^=1
        assert changed!=read(va,len(blob))
    print('rejected flips',hex(va),len(blob))

# Decode the two complementary capacity guards and their branch destinations.
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md=Cs(CS_ARCH_X86,CS_MODE_64)
md.detail=True
sample=(0,10,11,12,65535)


def capacity(blob):
    ins={i.address:i for i in md.disasm(bytes(blob),base)}
    load=ins[0x1cdd06f]
    assert load.mnemonic=='movzx' and load.operands[1].mem.disp==230
    result=[]
    for at,branch,dest in [(0x1cdd077,'jb',0x1cdced0),(0x1cdd09b,'jae',0x1cdd090)]:
        cmp=ins[at]
        jump=ins[at+cmp.size]
        assert cmp.mnemonic=='cmp' and jump.mnemonic==branch and jump.operands[0].imm==dest
        limit=cmp.operands[1].imm
        result.append([int((x<limit)==(branch=='jb')) for x in sample])
        print(hex(at),cmp.op_str,branch,jump.op_str,result[-1])
    return result


assert capacity(raw)==capacity(body)==[[1,1,0,0,0],[0,0,1,1,1]]
for addr in (0x1cdd07a,0x1cdd0a3):
    changed=bytearray(body)
    changed[addr-base]=12
    assert capacity(changed)!=capacity(body)
    print('rejected capacity 12',hex(addr))
