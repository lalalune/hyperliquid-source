"""Offline node #115 borrowed FixedBytes writer, from repository root."""
import bisect
import runpy
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

here = Path(__file__).resolve().parent
sys.argv.append(str(here))
a = SimpleNamespace(**runpy.run_path(str(here.parent/'direct-amount/replay.py')))
v = 0x298c640
src = here.parents[1]/'RE-011-node115-evm-block-writers'
doc = (src/'census.json').read_bytes()
blob = (src/'bodies.bin').read_bytes()
print(src.name, a.sha(doc), a.sha(blob), flush=True)
r, = [x for x in a.json.loads(doc)['windows'] if x['start']==v]
print(r, flush=True)
raw = blob[r['offset']:r['offset']+299]
assert a.sha(raw)==r['body_sha256'] and r['end']==v+299
print('source',raw.hex(), flush=True)
ins = a.body(v,len(raw))
a.trace(ins)
ix = {i.address:i for i in ins}
target = a.image[v-4096:v-4096+299]
assert a.sha(target)==r['target_body_sha256']
slots = (0x64dfa60,0x64dfa68)
assert sorted((x['r_offset'],x['r_info'],x['r_addend'])
              for x in a.elf.get_section_by_name('.rela.dyn').iter_relocations()
              if x['r_offset'] in slots)==[(slots[0],8,0x6500098),(slots[1],8,0x5cadd50)]
print('RELATIVE cache 64dfa60 -> 6500098, init 64dfa68 -> 5cadd50', flush=True)
for k in [0x5cadd50,0x25e8220,0x25e8750,0x2a31790]:
    body = a.body(k)
    if k==0x2a31790:
        refs = [i.address+i.size+i.disp for i in body if 'rip' in i.op_str]
        assert refs==[0x4503b0]+[0x455d40]*3
        a.trace(i for i in body if 'rip' in i.op_str)
for k,data in [(0x4503b0,bytes([15])*16),(0x455d40,b'0123456789abcdef')]:
    assert a.image[k:k+16]==data
    print(hex(k),data.hex(), flush=True)
plan = [(9,slots[0]),(2,0x455d40),(4,0x25e8220),(9,slots[1]),(4,0x2a31790),(4,0x25e8750)]
def place(bindings):
    out = bytearray(raw)
    for rel,(kind,dest) in zip(r['relocations'],bindings,strict=True):
        k = rel['offset']
        assert rel['type']==kind and rel['addend']==-4 and raw[k:k+4]==bytes(4)
        i, = [i for i in ins if i.address+i.size==v+k+4]
        assert i.address+(i.imm_offset if kind==4 else i.disp_offset)==v+k
        assert i.mnemonic in {9:['mov','call'],2:['lea'],4:['call']}[kind]
        struct.pack_into('<i',out,k,dest-v-k-4)
    return out
placed = place(plan)
assert placed==target
for j,(kind,dest) in enumerate(plan):
    assert place(plan[:j]+[(kind,dest+1)]+plan[j+1:])!=target
assert place(plan[:-1]+[(4,0x25e8bf0)])!=target
for j in range(len(raw)):
    bad = placed.copy()
    bad[j] ^= 1
    assert bad!=target
print('raw',sum(x==y for x,y in zip(raw,target)),'placed',len(raw),'rejected',306, flush=True)
# Trace result construction and feature tests from decoded instructions.
for k,s in [(0x65b,'byte ptr [rdx + 0xa], 0'),(0x65f,'0x298c6f7'),
            (0x696,'eax, 0x200'),(0x71c,'eax, 0x200'),(0x6f7,'edx, 0x20'),
            (0x72f,'esi, 0x20'),(0x73e,'edx, 0x42'),(0x704,'rax, 2'),
            (0x74b,'rax, 2'),(0x751,'qword ptr [rbx + 8], rax'),
            (0x755,'qword ptr [rbx + 0x10], rdx'),(0x759,'qword ptr [rbx], r15')]:
    assert ix[0x298c000+k].op_str==s
assert ix[0x298c67c].bytes[-2:]==b'0x'
for start in [0x298c708,0x298c74f]:
    for result in (0,1,2):
        branch = ix[start]
        assert branch.mnemonic in ('je','jne')
        pc = branch.operands[0].imm if (result==2)==(branch.mnemonic=='je') else start+branch.size
        tag = ix[0x298c651].operands[1].imm % (1<<64)
        if pc==0x298c70a:
            assert ix[pc].mnemonic=='add' and ix[pc].op_str=='r15, 4'
            tag += 4
            pc = ix[0x298c70e].operands[0].imm
        assert (pc,tag)==((0x298c759,2**63+4) if result==2 else (0x298c751,2**63))
        print(hex(start),result,hex(pc),hex(tag), flush=True)
# Enumerate rel32 candidates over .text, require a decoded FDE instruction boundary.
starts = sorted(a.frames)
sec = a.elf.get_section_by_name('.text')
b = sec.data()
hits = {}
for opcode,name in [(b'\xe8','call'),(b'\xe9','jmp')]:
    pos = -1
    while (pos:=b.find(opcode,pos+1,len(b)-4))>=0:
        site = sec['sh_addr']+pos
        if site+5+struct.unpack_from('<i',b,pos+1)[0]!=v:
            continue
        parent = starts[bisect.bisect_right(starts,site)-1]
        seq = a.body(parent)
        j, = [n for n,i in enumerate(seq) if i.address==site]
        assert seq[j].mnemonic==name and seq[j].op_str==hex(v)
        a.trace(seq[j-3:j+1])
        hits.setdefault(parent,[]).append(site)
assert hits=={0x21fde40:[0x21fdfe0,0x21fe15d,0x21fe199],0x2232a20:[0x2232dc6],
              0x22daf00:[0x22dafcf,0x22db010,0x22db092,0x22db0d3],
              0x22ec540:[0x22ec5e5],0x22f2a20:[0x22f2abf],0x2333f10:[0x233401c],
              0x233b3d0:[0x233b41b],0x233b840:[0x233b876]}
print('direct edges 11 calls 2 jumps 8 FDEs', flush=True)
