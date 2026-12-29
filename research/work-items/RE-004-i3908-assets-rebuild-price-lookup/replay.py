#!/usr/bin/env python3
"""Offline static comparison and authored-Rust tests. No target execution."""
import hashlib, io, json, pathlib, random, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as x
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END,SEARCH=0x3c48800,0x3c48912,0x45547e0
W=ROOT/'work/price-lookup-replay';W.mkdir(parents=True,exist_ok=True)
def run(args,**kw):return subprocess.run(list(map(str,args)),check=True,**kw)
def digest(b):return hashlib.sha256(b).hexdigest()
for name,sha in json.loads((P/'inputs.json').read_text(encoding="utf-8"))['files'].items():
    assert digest((ROOT/name).read_bytes())==sha,name
image=x.load_image(ROOT/'artifacts/node/115/hl-node',SHA)
assert image.exact_fde(START)==(START,END)
body=image.blob[image.offset(START):image.offset(END)]
cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
ins=list(cs.disasm(body,START));assert sum(i.size for i in ins)==len(body)
starts={i.address for i in ins};edges=[]
for i in ins:
    if i.mnemonic.startswith('j'):
        assert i.operands[0].type==2
        dst=i.operands[0].imm;assert dst in starts;edges.append([hex(i.address),hex(dst)])
relative=image.relative();fallback=relative[0x64e7168]
assert fallback==json.loads((P/'inputs.json').read_text(encoding="utf-8"))['fallback']
flags=['--edition=2024','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=16']
def build(label):
    d=pathlib.Path(tempfile.mkdtemp(prefix=label+'-',dir=W))
    run(['rustc','+1.95.0',*flags,'--crate-name','price_cgu','--crate-type=rlib',P/'candidate.rs','-o',d/'libprice.rlib'])
    run(['ar','x',d/'libprice.rlib'],cwd=d)
    results={}
    for path in sorted(d.glob('*.o')):
        e=ELFFile(io.BytesIO(path.read_bytes()))
        for sec in e.iter_sections():
            if sec.name.startswith('.text.') and 'binary_search_by' in sec.name:
                results['search']=sec.data()
            if sec.name=='.text.price_lookup':
                rs=e.get_section_by_name('.rela'+sec.name);sym=e.get_section(rs['sh_link']);rels=[]
                for r in rs.iter_relocations():
                    name=sym.get_symbol(r['r_info_sym']).name
                    if not name:
                        name=e.get_section(sym.get_symbol(r['r_info_sym'])['st_shndx']).name
                    rels.append((r['r_offset'],r['r_info_type'],r['r_addend'],'search' if 'binary_search_by' in name else 'fallback' if 'fallback' in name else name))
                results['body']=(sec.data(),rels)
    assert 'body' in results
    return results['body'],results.get('search')
first=build('a');assert first==build('b')
(built,rels),search_body=first
assert search_body is not None
search_start,search_end=image.exact_fde(SEARCH)
search_target=image.blob[image.offset(search_start):image.offset(search_end)]
assert search_body==search_target
for i in range(len(search_body)):
    mutated=bytearray(search_body);mutated[i]^=1;assert mutated!=search_target
assert rels==[(188,4,-4,'search'),(252,9,-4,'fallback')],rels
mask={j for off,*_ in rels for j in range(off,off+4)}
def compare(t,c,rs):
    assert len(t)==len(c)==274
    assert rs==rels
    assert all(t[i]==c[i] for i in range(274) if i not in mask)
    assert all(c[i]==0 for i in mask)
    assert START+192+struct.unpack_from('<i',t,188)[0]==SEARCH
    assert START+256+struct.unpack_from('<i',t,252)[0]==0x64e7168
compare(body,built,rels)
for i in range(274):
    for side in (0,1):
        b=bytearray(body if side==0 else built);b[i]^=1
        try:compare(b if side==0 else body,b if side==1 else built,rels)
        except AssertionError:pass
        else:raise AssertionError(('undetected mutation',side,i))
for t,c,rs in [(body[1:],built,rels),(body,built,rels[:-1])]:
    try:compare(t,c,rs)
    except AssertionError:pass
    else:raise AssertionError('extent/relocation control')
# Construct native memory layouts; all original instructions including ring search
# are interpreted. Only fallback is hooked, with explicit argument checks.
META=x.HEAP_BASE+0x100; DATA=x.HEAP_BASE+0x1000
F=0xfedcba9876543210
m=x.Machine(image);m.real=frozenset([SEARCH]);calls=[]
def hook(machine):
    assert machine.regs[x.RDI]==META
    calls.append(machine.regs[x.RSI]);machine.regs[x.RAX]=machine.regs[x.RSI]^F
m.slots[fallback]=hook
m.memory.statics[0x64e7168]=fallback
W64=lambda at,n:m.memory.write(at,8,n)
def simulate(kind,head,key,rows):
    calls.clear();m.memory.put_bytes(META,bytes(0x2b0))
    if kind==0:
        cap=max(1,len(rows));head%=cap
        for i,(k,v) in enumerate(rows):
            at=DATA+16*((head+i)%cap);W64(at,k);W64(at+8,v)
        m.memory.put_bytes(META+0x288,struct.pack('<QQQQ',cap,DATA,head,len(rows)))
    else:
        def node(at,items,children=()):
            m.memory.put_bytes(at,bytes(0x130))
            for i,(k,v) in enumerate(items):W64(at+8+i*8,k);W64(at+0x60+i*8,v)
            m.memory.write(at+0xba,2,len(items))
            for i,child in enumerate(children):W64(at+0xc0+i*8,child)
        height=0
        if len(rows)<=11:node(DATA,rows)
        else:
            # Eight leaves, each 7 or 11 entries, and seven separator keys.
            width=(len(rows)-7)//8;assert width in (7,11)
            children=[];separators=[]
            for j in range(8):
                at=DATA+0x1000+j*0x200;children.append(at)
                node(at,rows[j*(width+1):j*(width+1)+width])
                if j<7:separators.append(rows[j*(width+1)+width])
            node(DATA,separators,children);height=1
        m.memory.put_bytes(META+0x288,struct.pack('<QQQQ',1<<63,DATA if rows else 0,height,len(rows)))
    expected=dict(rows).get(key,key^F)
    got=m.run(START,{x.RDI:META,x.RSI:key})
    assert got==expected,(kind,head,key,got,expected)
    assert calls==([] if key in dict(rows) else [key])
    return expected
rng=random.Random(3908);fixtures=[];expected=[]
for n in [0,1,2,5,11,63,95]:
    keys=sorted(set([0,(1<<64)-1]+[rng.randrange(1,1<<64) for _ in range(max(0,n-2))]))[:n]
    rows=[(k,[0,1,(1<<64)-1,rng.getrandbits(64)][i%4]) for i,k in enumerate(keys)]
    queries=sorted(set([0,1,(1<<64)-1]+keys+[k-1 for k in keys if k]+[k+1 for k in keys if k<(1<<64)-1]))
    for kind in (0,1):
        for head in ([0,1,max(0,n-1)] if kind==0 else [0]):
            for key in queries:
                expected.append(simulate(kind,head,key,rows))
                fixtures.append(' '.join(map(str,[kind,head,key,n,*[a for row in rows for a in row]])))
run(['rustc','+1.95.0',*flags,P/'driver.rs','-o',W/'driver'])
p=run([W/'driver'],input='\n'.join(fixtures)+'\n',text=True,capture_output=True)
assert list(map(int,p.stdout.split()))==expected
# Concrete semantic corruption controls: zero-as-missing and missing-as-zero.
assert any(v==0 for v in expected)
assert simulate(0,0,7,[(7,0)])==0 and (7^F)!=0
assert simulate(1,0,8,[(7,0)])==(8^F)!=0
out={'target_sha256':SHA,'function':[hex(START),hex(END)],'target_body_sha256':digest(body),
 'candidate_body_sha256':digest(built),'complete_bytes':274,'raw_equal_bytes':sum(a==b for a,b in zip(body,built)),
 'nonrelocation_equal_bytes':266,'relocations':rels,'cfg_edges':edges,'fixtures':len(fixtures),
 'fixture_sha256':digest(('\n'.join(fixtures)+'\n').encode()),'mutation_controls':548,'search_raw_equal_bytes':len(search_body),'search_mutation_controls':len(search_body),
 'executed_target':False,'fallback_boundary_only':hex(fallback),'helper':{}}
for name,a in [('search',SEARCH),('fallback',fallback)]:
    start,end=image.exact_fde(a);b=image.blob[image.offset(start):image.offset(end)]
    out['helper'][name]={'fde':[hex(start),hex(end)],'sha256':digest(b)}
# Scan possible direct references, then require instruction boundaries in the
# enclosing real FDE. This is deliberately not an indirect-call census.
base,text=image.text_bytes();at=-1;xrefs=[]
while True:
    at=text.find(b'\xe8',at+1)
    if at<0:break
    if at+5>len(text) or base+at+5+struct.unpack_from('<i',text,at+1)[0]!=START:continue
    try:a,b=image.fde(base+at)
    except x.EvidenceError:continue
    decoded=list(cs.disasm(image.blob[image.offset(a):image.offset(b)],a))
    if any(i.address==base+at and i.mnemonic=='call' and i.operands[0].type==2 and i.operands[0].imm==START for i in decoded):
        xrefs.append({'call':hex(base+at),'fde':[hex(a),hex(b)]})
out['direct_xrefs']=xrefs
slots={slot for slot,dst in relative.items() if dst==START}
out['relocated_function_pointers']=[hex(slot) for slot in sorted(slots)]
indirect=[]
for caller in (0x28cd7a0,0x538cd30,0x5397b50):
    a,b=image.exact_fde(caller)
    for i in cs.disasm(image.blob[image.offset(a):image.offset(b)],a):
        if i.mnemonic=='call' and i.operands[0].type==3:
            mem=i.operands[0].mem
            if i.reg_name(mem.base)=='rip' and i.address+i.size+mem.disp in slots:
                indirect.append({'call':hex(i.address),'slot':hex(i.address+i.size+mem.disp),'fde':[hex(a),hex(b)]})
assert len(indirect)==3
out['focused_indirect_xrefs']=indirect
out['instructions']=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]
print(json.dumps(out,indent=2))
