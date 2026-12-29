#!/usr/bin/env python3
"""No-argument static proof and authored Rust fixtures; never executes the target."""
import hashlib, importlib.util, io, json, random, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent
R=P.parents[2]
W=R/'work/w32/native-head';W.mkdir(parents=True,exist_ok=True)
def run(cmd,**kw):
    return subprocess.run(cmd,cwd=R,check=True,text=True,capture_output=True,**kw).stdout
sha=lambda b:hashlib.sha256(b).hexdigest()
# Reuse only the established static ELF reader, not its semantic oracle.
spec=importlib.util.spec_from_file_location('static_reader',R/'research/work-items/RE-010-i3917-bridge-rebuild-recursive-word-sizes/replay.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.BOUNDS={0x169e5a0:169,0x169df80:580,0x169c890:100,0x169e1d0:370}
blob=(R/'artifacts/node/115/hl-node').read_bytes()
elf,records,_=m.inspect_target(blob)
records.pop('tail_table')
body=m.read_va(elf,0x169e5a0,169)
cs=m.Cs(m.CS_ARCH_X86,m.CS_MODE_64)
asm='\n'.join(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(body,0x169e5a0))+'\n'
# Focused caller edge in the complete enclosing encoder body.
caller=list(cs.disasm(m.read_va(elf,0x169e1d0,370),0x169e1d0))
xrefs=[[hex(i.address),i.bytes.hex(),i.op_str] for i in caller if i.mnemonic=='call' and i.op_str=='0x169e5a0']
assert xrefs
records['caller_xrefs']=xrefs
flags=['--edition=2021','--crate-type=lib','--crate-name=native_head','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','panic=abort','--remap-path-prefix='+str(R)+'=.']
for n in (1,2):run(['rustc',*flags,str(P/'implementation.rs'),'-o',str(W/f'head{n}.o')])
a=(W/'head1.o').read_bytes();assert a==(W/'head2.o').read_bytes()
e=ELFFile(io.BytesIO(a));sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='write_head')
sec=e.get_section(sym['st_shndx']);fresh=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
rel=[]
for s in e.iter_sections():
    if isinstance(s,RelocationSection) and s['sh_info']==sym['st_shndx']:
        syms=e.get_section(s['sh_link'])
        for v in s.iter_relocations():rel.append({'offset':v['r_offset'],'type':v['r_info_type'],'addend':v['r_addend'],'symbol':syms.get_symbol(v['r_info_sym']).name})
comparison={'rustc':run(['rustc','-vV']),'flags':flags[:-1]+['--remap-path-prefix=<checkout>=.'],'object_sha256':sha(a),'source_length':len(fresh),'target_length':len(body),'fresh_hex':fresh.hex(),'source_sha256':sha(fresh),'raw_equal':fresh==body,'relocations':rel,'masks':[]}
if len(fresh)==len(body):comparison['raw_equal_bytes']=sum(a==b for a,b in zip(fresh,body))
# Integrity controls are explicit byte commitments, not target execution.
for i in range(len(body)):
    b=bytearray(body);b[i]^=1;assert sha(b)!=sha(body)
assert sha(body[:-1])!=sha(body)
# Independently framed expected words: group heads flatten recursively, dynamic
# classes emit only the supplied offset; children of static groups receive zero.
def encode(t,offset):
    tag,value=t
    if tag==0:return bytes([value&255])*32
    if tag==1:return b''.join(encode(c,0) for c in value)
    return offset.to_bytes(32,'big')
def wire(t):
    tag,v=t
    return f'{tag} {v}' if tag in (0,2) else f'{tag} {len(v)} '+ ' '.join(wire(c) for c in v)
rng=random.Random(391732)
def tree(depth):
    tag=rng.randrange(5)
    if tag in (0,2):return(tag,rng.choice([0,1,255,256,2**32-1]))
    return(tag,[] if not depth else [tree(depth-1) for _ in range(rng.randrange(4))])
trees=[(0,n) for n in (0,1,127,128,255,256,2**32-1)]+[(2,2**32-1)]
for tag in (1,3,4):trees += [(tag,[]),(tag,[(0,17),(2,99)]),(tag,[(1,[(0,19),(4,[])])])]
trees += [tree(4) for _ in range(220)]
fixtures=[];expected=[]
for t in trees:
    for off in (0,1,31,32,255,256,2**31,2**32-1):
        prefix=rng.randrange(4);spare=rng.choice([0,1,2,16]);fixtures.append(f'{off} {prefix} {spare} '+wire(t));expected.append((bytes([0xa5])*32*prefix+encode(t,off)).hex())
data='\n'.join(fixtures)+'\n'
source=(P/'implementation.rs').read_text(encoding="utf-8");harness=(P/'harness.rs').read_text(encoding="utf-8")
mutants={'endian':('offset.to_be_bytes()','offset.to_le_bytes()'),'recursive_offset':('write_head(child, out, 0)','write_head(child, out, offset)'),'missing_leaf':('raw_words(out, *raw)','{ let _ = (out, raw); }'),'offset_lane':('word[28..]','word[24..28]')}
results={}
for name,change in [('baseline',None),*mutants.items()]:
    d=W/name;d.mkdir(exist_ok=True)
    text=source
    if change:assert text.count(change[0])==1;text=text.replace(*change)
    (d/'implementation.rs').write_text(text, encoding="utf-8");(d/'harness.rs').write_text(harness, encoding="utf-8")
    run(['rustc','--edition=2021','-C','opt-level=2',str(d/'harness.rs'),'-o',str(d/'fixture')])
    actual=run([str(d/'fixture')],input=data).splitlines();assert len(actual)==len(expected)
    wrong=sum(a!=b for a,b in zip(actual,expected));results[name]=wrong
    assert (wrong==0) if change is None else (wrong>0)
summary={'cases':len(fixtures),'mutant_mismatches':results,'integrity_controls':170,'two_builds_identical':True,'captured_execution':False}
outputs={'records.json':json.dumps(records,indent=2)+'\n','comparison.json':json.dumps(comparison,indent=2)+'\n','results.json':json.dumps(summary,indent=2)+'\n','observations.asm':asm}
for name,value in outputs.items():
    if '--record' in sys.argv:(P/name).write_text(value, encoding="utf-8")
    else:assert (P/name).read_text(encoding="utf-8")==value,name
if '--record' not in sys.argv:
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,path=line.split('  ',1);assert sha((R/path).read_bytes())==digest,path
print(json.dumps(summary,sort_keys=True));print('comparison:',len(fresh),'source /',len(body),'target bytes;',comparison['raw_equal'],'raw equal')
