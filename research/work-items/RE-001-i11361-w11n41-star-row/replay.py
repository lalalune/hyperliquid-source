#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No target execution: interpret one native function and run independent Rust."""
import hashlib, json, pathlib, subprocess, sys
ROOT=pathlib.Path(__file__).resolve().parents[3]
P=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as X
assert __debug__
image=X.load_image()
ENTRY=0x2f19330
assert image.exact_fde(ENTRY)==(ENTRY,0x2f19518)
N=1<<63; MAX=(1<<64)-1
# Existing inventory names the query; direct target call operands bind the new leaf.
query=json.loads((ROOT/'research/work-items/RE-015-node115-info-api-query-map/query-map.json').read_text(encoding="utf-8"))
arm=next(a for a in query['arms'] if a['name']=='userStarState')
assert arm['arm']==54 and arm['inner'][0]['poll']=='0x2979370'
assert image.relative()[0x6442960+24]==0x2979370
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
cs=Cs(CS_ARCH_X86,CS_MODE_64)
edges={0x29793de:0x29b09f0,0x29b0a6a:0x2a53be0,0x29b120e:0x2a53be0,0x2a53d5e:0x2eed750,0x2a53ec3:0x2eed750,0x2eed773:0x2eed140,0x2eed19e:ENTRY,0x2eed25b:ENTRY}
for site,dest in edges.items():
    ins=next(cs.disasm(image.blob[image.offset(site):image.offset(site)+5],site))
    assert ins.mnemonic=='call' and ins.op_str==hex(dest)
# Re-export full mapper disassembly and focused ownership edges.
with (P/'static.txt').open('w') as out:
    for va in [ENTRY,0x2eed140,0x2eed750,0x2a53be0,0x29b09f0,0x2979370,0x2980890]:
        a,b=image.exact_fde(va); out.write(f'FDE {a:#x}..{b:#x}, file {image.offset(a):#x}\n')
        for ins in cs.disasm(image.blob[image.offset(a):image.offset(b)],a):
            if va==ENTRY or ins.address in edges:
                out.write(f'{ins.address:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}'.rstrip()+'\n')

def oracle(case,patches=None):
    marker,kind,nonempty,cap,head,length,rank,tag,value,name=case
    m=X.Machine(image,patches); mem=m.memory; cursor=X.HEAP_BASE; events=[]
    def alloc(n):
        nonlocal cursor
        p=cursor; cursor+=(max(n,1)+15)&~15; mem.put_bytes(p,bytes(max(n,1))); return p
    out=alloc(32); mem.put_bytes(out,bytes([0xa5])*32)
    record=alloc(0x510); nameref=alloc(24); nameptr=alloc(len(name)); mem.put_bytes(nameptr,name)
    mem.write(nameref+8,8,nameptr); mem.write(nameref+16,8,len(name)); mem.write(record+0x4a0,8,nameref)
    mem.write(record+0x378,8,marker)
    key=alloc(20); mem.put_bytes(key,bytes(range(20))); keyptr=alloc(8); mem.write(keyptr,8,key); ctx=alloc(8); mem.write(ctx,8,keyptr)
    storage=alloc(max(1,cap)*22); tree=alloc(0x100)
    if cap and rank<length:
        mem.put_bytes(storage+22*((head+rank)%cap)+20,bytes([tag,value]))
    mem.put_bytes(tree+0xe8,bytes([tag,value]))
    mem.write(record+0x408,8,N+1 if kind==0 else N if kind==1 else cap)
    mem.write(record+0x410,8,nonempty if kind==1 else storage)
    mem.write(record+0x418,8,tree if kind==1 else head)
    mem.write(record+0x420,8,length)
    owned={}
    def malloc(q):
        size=q.regs[X.RDI]; p=alloc(size); owned[p]=size; events.append(['alloc',size]); q.regs[X.RAX]=p
    def memcpy(q):
        mem.copy(q.regs[X.RDI],q.regs[X.RSI],q.regs[X.RDX]); q.regs[X.RAX]=q.regs[X.RDI]
    def free(q):
        p=q.regs[X.RDI]; assert owned.pop(p)==q.regs[X.RSI]; events.append(['free',q.regs[X.RSI]])
    def tree_lookup(q):
        assert mem.bytes_at(q.regs[X.RCX],20)==bytes(range(20))
        assert q.regs[X.RSI]==nonempty and q.regs[X.RDX]==tree
        events.append(['tree']); dst=q.regs[X.RDI]; mem.write(dst,4,int(rank==MAX)); mem.write(dst+8,8,tree); mem.write(dst+24,8,0)
    def rank_lookup(q):
        assert q.regs[X.RDI]==record+0x408 and mem.bytes_at(q.regs[X.RSI],20)==bytes(range(20))
        events.append(['rank']); q.regs[X.RAX]=int(rank==MAX); q.regs[X.RDX]=rank; q.keep_rdx=True
    rel=image.relative()
    for slot in [0x64df480,0x64df4a0]: mem.statics[slot]=rel[slot]
    mem.statics[0x64df508]=0xdead1000
    m.slots={rel[0x64df480]:malloc,0xdead1000:memcpy,rel[0x64df4a0]:free}
    m.calls={0x35bea90:tree_lookup,0x455ada0:rank_lookup}
    m.run(ENTRY,{X.RDI:out,X.RSI:ctx,X.RDX:record})
    if mem.read(out,8)==N:
        assert not owned
        result='absent'
    else:
        size=mem.read(out+16,8); ptr=mem.read(out+8,8)
        assert size==len(name) and mem.read(out,8)==size
        assert owned==({ptr:size} if size else {})
        result=(mem.bytes_at(ptr,size).hex() if size else '-')+' '+('null' if mem.read(out+24,1)==2 else f'{mem.read(out+24,1)} {mem.read(out+25,1)}')
    return result,events,m.seen

cases=[]
for name in [b'',b'A',b'\xc3\xa9\x22\x0a',bytes(range(32))]:
    for marker in [0,N,N-1,N+1,MAX]:
        for kind,nonempty,cap,head,length,rank in [(0,0,0,0,0,0),(1,0,0,0,0,0),(1,1,0,0,0,MAX),(1,1,0,0,0,0),(2,0,4,0,0,MAX),(2,0,4,0,2,2),(2,0,4,0,2,1),(2,0,4,3,2,1),(2,0,1,0,1,0)]:
            for tag,value in [(0,0),(1,1),(2,255),(0,255)]:
                cases.append((marker,kind,nonempty,cap,head,length,rank,tag,value,name))
def inputs():
    return ''.join(' '.join(map(str,c[:9]))+' '+(c[9].hex() or '-')+'\n' for c in cases)
baseline=[]; seen=set(); records=[]
for c in cases:
    result,events,visited=oracle(c); baseline.append(result); seen|=visited
    records.append({'input':list(c[:9])+[c[9].hex()],'result':result,'events':events})
# All products stay inside this new packet, ignored by its .gitignore.
B=P/'build'; B.mkdir(exist_ok=True)
subprocess.run(['rustc','--edition=2024','-O',str(P/'row.rs'),'-o',str(B/'probe')],check=True)
actual=subprocess.run([str(B/'probe')],input=inputs(),text=True,capture_output=True,check=True).stdout.splitlines()
assert actual==baseline
subprocess.run(['rustc','--edition=2024','--test',str(P/'row.rs'),'-o',str(B/'tests')],check=True)
subprocess.run([str(B/'tests')],check=True)
# Instruction-level corruption controls: exact expected original byte then patch in memory.
mutants=[(0x2f19351,0x71,0x70),(0x2f193f7,0x75,0x74),(0x2f19431,0x74,0x75),(0x2f1944e,0x74,0x75),(0x2f1947a,0x85,0x84),(0x2f19487,0x83,0x87),(0x2f1949a,0x43,0x42),(0x2f194d5,0x02,0x03)]
rejected=[]
for va,old,new in mutants:
    assert image.blob[image.offset(va)]==old,(hex(va),image.blob[image.offset(va)],old)
    killed=False
    for c,want in zip(cases,baseline):
        try: got=oracle(c,{va:new})[0]
        except (X.Halt,AssertionError): killed=True; break
        if got!=want: killed=True; break
    assert killed,hex(va)
    rejected.append(hex(va))
# Rust semantic mutants must fail the same target-derived corpus.
src=(P/'row.rs').read_text(encoding="utf-8")
for i,(old,new) in enumerate([('marker == NICHE','marker >= NICHE'),('rank >= len','rank > len'),('index >= capacity','index > capacity'),('cell[0] == 2','cell[0] == 1')]):
    assert old in src
    path=B/f'mutant{i}.rs'; path.write_text(src.replace(old,new), encoding="utf-8")
    subprocess.run(['rustc','--edition=2024','-O',str(path),'-o',str(B/f'mutant{i}')],check=True)
    r=subprocess.run([str(B/f'mutant{i}')],input=inputs(),text=True,capture_output=True)
    assert r.returncode or r.stdout.splitlines()!=baseline
report={'target_sha256':X.SHA256,'fde':[hex(ENTRY),hex(0x2f19518)],'cases':len(cases),'visited_instructions':len(seen),'operand_mutants_rejected':rejected,'rust_mutants_rejected':4,'native_execution':False,'helper_boundary':['0x35bea90 tree lookup fixture','0x455ada0 rank lookup fixture','allocation/memcpy/free modeled']}
# Full independently compiled function extent; no masks or target-byte transplant.
from elftools.elf.elffile import ELFFile
import io
bodies=[]
for suffix in ['a','b']:
    obj=B/f'row-{suffix}.o'
    subprocess.run(['rustc','--edition=2024','-O','--emit=obj',str(P/'row.rs'),'-o',str(obj)],check=True)
    elf=ELFFile(io.BytesIO(obj.read_bytes()))
    symbols=[s for s in elf.get_section_by_name('.symtab').iter_symbols() if 'convert_row' in s.name and s['st_size']]
    assert len(symbols)==1
    sym=symbols[0]; sec=elf.get_section(sym['st_shndx']); start=sym['st_value']-sec['sh_addr']
    bodies.append(sec.data()[start:start+sym['st_size']])
assert bodies[0]==bodies[1]
target=image.blob[image.offset(ENTRY):image.offset(0x2f19518)]
report['comparison']={'source_length':len(bodies[0]),'target_length':len(target),'source_sha256':hashlib.sha256(bodies[0]).hexdigest(),'target_sha256':hashlib.sha256(target).hexdigest(),'raw_equal':bodies[0]==target,'mode':'extent-mismatch' if len(bodies[0])!=len(target) else 'unaltered-full-body','normalization_masks':[],'two_build_function_bytes_equal':True}
print(json.dumps(report,indent=2))
(P/'results.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
# Small representative raw comparisons; full corpus is generated deterministically above.
(P/'comparisons.json').write_text('[\n'+',\n'.join(json.dumps(r,separators=(',',':')) for r in records[0:36]+records[-36:])+'\n]\n', encoding="utf-8")
