#!/usr/bin/env python3
"""Run from repository root, no arguments. Writes only ignored work/."""
import hashlib,json,subprocess,sys,io
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from oracle import Machine,Stop
ROOT=Path(__file__).resolve().parents[3];P=Path(__file__).resolve().parent
W=ROOT/'work/w34-round7/result-hex';W.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as c
import fde_extents
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.run(args,cwd=ROOT,check=True,capture_output=True,text=True,**kw)
data=c.TARGET.read_bytes();assert sha(data)==c.SHA115
image=c.Image(data);start,end=0x58603e0,0x5860563
_,fdes,_=fde_extents.fde_extents(data)
assert next(x for x in fdes if x['start']==start)['end']==end
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
body=image.read(start,end-start)
assert sha(body)=='c2e8992764d754eb03465f84bb78ba53aa20480fa5d2be8a1732146a59ab4ccf'
ins=list(md.disasm(body,start))
assert sum(i.size for i in ins)==end-start
bounds={i.address for i in ins}
for i in ins:
 if i.mnemonic.startswith('j'):assert i.operands[0].imm in bounds
assert image.read(0x455d40,16)==b'0123456789abcdef'
caller=next(x for x in fdes if x['start']==0x531cd60);assert caller['end']==0x531ceab
caller_ins=list(md.disasm(image.read(caller['start'],caller['end']-caller['start']),caller['start']))
xrefs=[i for i in caller_ins if i.mnemonic=='call' and i.op_str==hex(start)];assert len(xrefs)==1
elf=ELFFile(io.BytesIO(data));slots={0x64df480,0x64df498,0x64dfa60,0x64dfa68,0x64df520,0x64df4a0};rels=[]
for sec in elf.iter_sections():
 if sec['sh_type']=='SHT_RELA':
  for r in sec.iter_relocations():
   if r['r_offset'] in slots:
    assert r['r_info_type']==8
    rels.append({'slot':hex(r['r_offset']),'type':8,'addend':hex(r['r_addend'])})
assert {r['slot']:r['addend'] for r in rels}=={'0x64df480':'0x6355830','0x64df498':'0x141e264','0x64df4a0':'0x635de30','0x64df520':'0x1681da0','0x64dfa60':'0x6500098','0x64dfa68':'0x5cadd50'}
observations='\n'.join(f'{i.address:08x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins+xrefs)+'\n'
(W/'observations.txt').write_text(observations, encoding="utf-8")
if (P/'observations.txt').exists():assert observations==(P/'observations.txt').read_text(encoding="utf-8")
source=ROOT/'src/evm/src/result_hex.rs'
cases=[b'']+[bytes([b]) for b in range(256)]+[bytes([b,255-b,b^0x55]) for b in range(256)]
cases += [bytes((j*73+19)&255 for j in range(n)) for n in list(range(2,66))+[127,128,129,255,256,257,1024]]
trace=set();expected=[]
for b in cases:
 m=Machine(image,ins,b);m.run();expected.append(m.output().decode());trace.update(m.trace)
 assert m.events[0][0]==0x64df480 and m.events[0][1][0]==2*len(b)+2
 assert len(m.events)==1
# Lazy CPU initialization is interpreted through its call boundary, returning a
# nonzero feature word with bit 0x200 clear. The initializer itself is not run.
for b in cases[::17]:
 m=Machine(image,ins,b,feature=0);m.run();assert m.output().decode()==expected[cases.index(b)]
 assert [e[0] for e in m.events]==[0x64df480,0x64dfa68];trace.update(m.trace)
# Original allocation failure and signed-size/zero branches stop at exact calls.
failures=[]
for n,allocate in [(0,False),(5,False),((1<<62)-1,True),((1<<63)-1,True)]:
 m=Machine(image,ins,b'',allocate=allocate);m.reg['rdx']=n
 try:m.run();raise AssertionError('expected failure boundary')
 except Stop as e:failures.append({'length':n,'allocate':allocate,'call':e.args[0]});trace.update(m.trace)
assert failures[0]['call']==(0x64df498,(1,2,0x5c5c5c5c5c5c5c5c))
assert failures[1]['call'][0]==0x64df498 and failures[1]['call'][1][:2]==(1,12)
assert failures[2]['call'][1][:2]==(0,1<<63)
assert failures[3]['call'][0]==0x64df520
inputs='\n'.join(b.hex() for b in cases)+'\n'
def build(source_path,label):
 directory=W/label;directory.mkdir(exist_ok=True)
 lib=directory/'libresult_hex.rlib';exe=directory/'probe'
 run(['rustc','--edition=2021','--crate-type=rlib','--crate-name=result_hex','-C','opt-level=3','--remap-path-prefix',str(ROOT)+'=/recovered',str(source_path),'-o',str(lib)])
 run(['rustc','--edition=2021','-C','opt-level=3',str(P/'probe.rs'),'--extern','result_hex='+str(lib),'-o',str(exe)])
 return lib,run([str(exe)],input=inputs).stdout.splitlines()
lib,actual=build(source,'first');lib2,again=build(source,'second')
assert sha(lib.read_bytes())==sha(lib2.read_bytes());assert actual==expected==again
mutations={
 'uppercase':('0123456789abcdef','0123456789ABCDEF'),
 'wrong-prefix':('output.push_str("0x")','output.push_str("0X")'),
 'reverse-high':('(byte >> 4)','(byte & 15)'),
 'drop-last':('for byte in input {','for byte in &input[..input.len().saturating_sub(1)] {')}
rejected={}
for name,(a,b) in mutations.items():
 text=source.read_text(encoding="utf-8");assert a in text
 path=W/(name+'.rs');path.write_text(text.replace(a,b), encoding="utf-8")
 _,wrong=build(path,name);rejected[name]=sum(x!=y for x,y in zip(expected,wrong));assert rejected[name]>0
# Semantic corruption control: retain target metadata, alter just nibble shift.
mut=bytearray(body);off=0x58604f6-start;assert mut[off:off+3]==bytes.fromhex('c1e904');mut[off+2]=3
bad=list(md.disasm(bytes(mut),start));m=Machine(image,bad,b'\xab');m.run();assert m.output()!=b'0xab'
report={'target_sha256':c.SHA115,'source_sha256':sha(source.read_bytes()),'body_sha256':sha(body),'extent':[hex(start),hex(end)],'bytes':len(body),'instructions':len(ins),'visited_instructions':len(trace),'unvisited':[hex(i.address) for i in ins if i.address not in trace],'cases':len(cases),'lazy_cases':len(cases[::17]),'failure_boundary_controls':failures,'negative_rust_controls':rejected,'target_mutation_rejected':True,'raw_byte_identity_claim':False,'normalization_masks':[],'relocations':rels,'caller':hex(xrefs[0].address),'rustc':run(['rustc','--version']).stdout.strip(),'capstone':capstone.__version__,'two_build_rlib_sha256':sha(lib.read_bytes()),'output_sha256':sha(('\n'.join(expected)+'\n').encode())}
assert json.loads(json.dumps(report)) == json.loads((P/'report.json').read_text(encoding="utf-8"))
(W/'report.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
(W/'selected.json').write_text(json.dumps([{'input':cases[j].hex(),'output':expected[j]} for j in [0,1,16,171,256,257,512,513,len(cases)-2]],indent=2)+'\n', encoding="utf-8")
print(json.dumps(report,indent=2))
