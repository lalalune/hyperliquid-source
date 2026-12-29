#!/usr/bin/env python3
"""MIT. Static decoded reduction with synthetic helper outputs; never runs target."""
import hashlib,io,json,pathlib,random,re,struct,subprocess,sys
import capstone
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK=(1<<64)-1
RANGES=[(0x36931e0,0x3693566),(0x2c32960,0x2c3323d),(0x24e5f90,0x24e61af)]
SPANS=[(0x3693447,0x3693566),(0x36932bd,0x36932de),(0x2c32d7b,0x2c32dc7),(0x2c330dc,0x2c330f1),(0x24e6066,0x24e607b)]
A={
0x36932d6:('xor','r13d, r13d'),
0x3693447:('mov','qword ptr [rsp + 0xa0], rax'),0x369344f:('mov','qword ptr [rsp + 0xa8], rbp'),
0x3693457:('mov','rax, qword ptr [rsp + 0x68]'),0x369345c:('mov','qword ptr [rsp + 0xb0], rax'),
0x3693464:('mov','qword ptr [rsp + 0xb8], r12'),0x369346c:('mov','rax, qword ptr [rsp + 0x70]'),
0x3693471:('mov','qword ptr [rsp + 0xc0], rax'),0x3693479:('lea','rdi, [rsp + 0x80]'),
0x3693481:('lea','rsi, [rsp + 0xa0]'),0x3693489:('call','0x4215360'),
0x369348e:('cmp','byte ptr [rsp + 0x90], 0'),0x3693496:('jne','0x36934e0'),
0x3693498:('cmp','byte ptr [rsp + 0x80], 0'),0x36934a0:('jne','0x36934e0'),
0x36934a2:('mov','rax, qword ptr [rsp + 0x98]'),0x36934aa:('test','rax, rax'),0x36934ad:('js','0x3693541'),
0x36934b3:('mov','rcx, qword ptr [rsp + 0x88]'),0x36934bb:('test','rcx, rcx'),0x36934be:('js','0x3693541'),
0x36934c4:('sub','rax, rcx'),0x36934c7:('mov','rcx, r13'),0x36934ca:('add','rcx, rax'),
0x36934cd:('jo','0x36934fb'),0x36934d4:('mov','r13, rcx'),0x36934d7:('jmp','0x36932e5'),
0x36934e5:('jmp','0x36932e5'),0x36934fb:('sar','rcx, 0x3f'),
0x36934ff:('movabs','rdx, 0x8000000000000000'),0x3693509:('xor','rcx, rdx'),
0x369350c:('add','r13, rax'),0x369350f:('cmovo','r13, rcx'),0x3693513:('xor','edi, edi'),
0x3693527:('jmp','0x36932e5'),0x369352c:('mov','rax, r13'),
0x2c32d7b:('lea','rdi, [r15 + 0x670]'),0x2c32d82:('mov','eax, dword ptr [rbx + 0x10]'),
0x2c32d85:('mov','dword ptr [rsp + 0x30], eax'),0x2c32d89:('movupd','xmm0, xmmword ptr [rbx]'),
0x2c32d8d:('movapd','xmmword ptr [rsp + 0x20], xmm0'),0x2c32d93:('lea','rsi, [rsp + 0x20]'),
0x2c32d9e:('lea','rsi, [r15 + 0x6c8]'),0x2c32da5:('lea','rdx, [r15 + 0x80]'),
0x2c32dac:('add','r15, 0x3ad8'),0x2c32db3:('mov','rdi, rax'),0x2c32db6:('mov','rcx, r15'),
0x2c32dbf:('mov','r14, rax'),0x2c32dc2:('jmp','0x2c330dc'),0x2c330dc:('mov','rax, r14'),
0x24e6071:('call','0x2c32960'),0x24e6076:('test','rax, rax'),0x24e6079:('jne','0x24e60c0')}
SLOTS={0x2c32d98:(0x64e6498,0x369a210),0x2c32db9:(0x64e7b58,0x36931e0),0x369351c:(0x64e4ea8,0x4524e40),0x3693560:(0x64df6a0,0x1680c30)}
def signed(v):return v if v<1<<63 else v-(1<<64)
def facts(ins):
 for a,w in A.items():
  i=ins.get(a);assert i and (i.mnemonic,i.op_str)==w,hex(a)
def walk(ins,rows):
 # Interpret only this finite arithmetic/branch slice on synthetic stack results.
 # Iterator, lookup, valuation, diagnostic and panic bodies are not executed.
 r={'r13':0};alerts=0;visited=set()
 for row in rows:
  mem={0x80:row[0],0x88:row[1],0x90:row[2],0x98:row[3],0x18:2};pc=0x369348e
  z=s=o=False
  def get(op):
   if op.type==capstone.CS_OP_IMM:return op.imm&MASK
   if op.type==capstone.CS_OP_REG:return r.get(ins[pc].reg_name(op.reg),0)
   assert op.type==capstone.CS_OP_MEM and ins[pc].reg_name(op.mem.base)=='rsp'
   return mem[op.mem.disp]
  for step in range(80):
   if pc==0x36932e5:break
   if pc==0x3693541:return f'panic {signed(r["r13"])} {alerts}',visited
   i=ins[pc];visited.add(pc);m=i.mnemonic;ops=i.operands;nxt=pc+i.size
   if m in ('mov','movabs'):
    assert ops[0].type==capstone.CS_OP_REG
    r[i.reg_name(ops[0].reg)]=get(ops[1])
   elif m in ('cmp','test','sub','add','xor','sar'):
    x,y=get(ops[0]),get(ops[1]);o=False
    if m in ('sub','cmp'):
     v=(x-y)&MASK;o=bool(((x^y)&(x^v))>>63)
    elif m=='add':
     v=(x+y)&MASK;o=bool((~(x^y)&(x^v)&(1<<63)))
    elif m in ('xor','test'):v=x^y if m=='xor' else x&y
    else:v=(signed(x)>>y)&MASK
    z=v==0;s=bool(v>>63)
    if m not in ('cmp','test'):r[i.reg_name(ops[0].reg)]=v
   elif m=='cmovo':
    if o:r[i.reg_name(ops[0].reg)]=get(ops[1])
   elif m in ('jne','je','js','jns','jo','jno','jmp'):
    if m=='jmp' or {'jne':not z,'je':z,'js':s,'jns':not s,'jo':o,'jno':not o}.get(m):nxt=ops[0].imm
   elif m=='lea':pass # diagnostic Location only
   elif m=='call':
    assert pc==0x369351c;alerts+=1
   else:raise AssertionError((hex(pc),m))
   pc=nxt
  else:raise AssertionError('branch slice did not terminate')
 return f'return {signed(r["r13"])} {alerts}',visited

def main():
 raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(raw).hexdigest()==DIGEST
 e=ELFFile(io.BytesIO(raw));sections=list(e.iter_sections())
 def read(a,n):
  sec=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  off=a-sec['sh_addr']+sec['sh_offset'];return raw[off:off+n],off
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 ins={};bodies=[]
 frames=subprocess.check_output(['readelf','--debug-dump=frames',str(ROOT/'artifacts/node/115/hl-node')],text=True)
 fdes={(int(a,16),int(b,16)) for a,b in re.findall(r'FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+)',frames)}
 for a,b in RANGES:
  assert (a,b) in fdes and (a+1,b) not in fdes and (a,b-1) not in fdes
  body,off=read(a,b-a);decoded=list(md.disasm(body,a));assert sum(i.size for i in decoded)==b-a
  ins.update({i.address:i for i in decoded});bodies.append({'fde':[hex(a),hex(b)],'file_offset':hex(off),'sha256':hashlib.sha256(body).hexdigest()})
 facts(ins)
 assert (ins[0x24e6069].mnemonic,ins[0x24e6069].op_str)==('mov','esi, 3')
 table,_=read(0x60a778,20);assert 0x60a778+struct.unpack('<5i',table)[3]==0x2c32d7b
 rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
 for a,(slot,target) in SLOTS.items():
  i=ins[a];assert i.mnemonic=='call' and i.address+i.size+i.operands[0].mem.disp==slot
  rr=rel[slot];assert (rr['r_info_type'],rr['r_info_sym'],rr['r_addend'])==(8,0,target)
 rng=random.Random(391439);hi=(1<<63)-1
 vals=[0,1,2,hi-1,hi,1<<63,MASK]
 cases=[[]]+[[[fa,a,fb,b]] for fa in [0,1,2,255] for fb in [0,1,2,255] for a in vals for b in vals]
 for n in [2,3,4,8]:
  for _ in range(1000):cases.append([[rng.choice([0,0,0,1,2]),rng.choice(vals),rng.choice([0,0,0,1,2]),rng.choice(vals)] for _ in range(n)])
 cases += [[[0,0,0,hi],[0,0,0,hi],[0,hi,0,0]],[[0,hi,0,0],[0,hi,0,0],[0,0,0,hi]],[[0,0,0,17],[0,17,0,0]],[[0,17,0,0]]]
 expected=[];visited=set()
 for rows in cases:
  out,seen=walk(ins,rows);expected.append(out);visited|=seen
 assert expected[-4:]==[f'return 0 1','return -1 1','return 0 0','return -17 0']
 build=ROOT/'work/worker39-tag3-net';build.mkdir(parents=True,exist_ok=True)
 rustc=subprocess.check_output(['rustc','--version'],text=True).strip();assert '1.95.0' in rustc
 fixtures=''.join(' '.join(str(x) for row in rows for x in row)+'\n' for rows in cases)
 for opt in ['0','2']:
  exe=build/f'model-{opt}'
  subprocess.run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'model.rs'),'-o',str(exe)],check=True)
  got=subprocess.run([str(exe)],input=fixtures,text=True,capture_output=True,check=True)
  assert got.stdout.splitlines()==expected,opt
 killed=0
 for a in A:
  bb=bytearray(ins[a].bytes);bb[-1]^=1;ds=list(md.disasm(bytes(bb),a));bad=dict(ins);bad[a]=ds[0] if ds else None
  try:facts(bad)
  except AssertionError:killed+=1
  else:raise AssertionError(('undetected instruction mutation',hex(a)))
 behavioral={}
 for a in [0x3693496,0x36934a0,0x36934ad,0x36934be,0x36934cd,0x36934c4]:
  bb=bytearray(ins[a].bytes)
  if a==0x36934c4:bb[1]=0x01 # sub -> add, same operands
  elif bb[0]==0x0f:bb[1]^=1
  else:bb[0]^=1
  mutated=list(md.disasm(bytes(bb),a));assert len(mutated)==1
  bad=dict(ins);bad[a]=mutated[0];different=0
  for rows,want in zip(cases,expected):
   got,_=walk(bad,rows)
   different+=got!=want
  assert different>0,hex(a)
  behavioral[hex(a)]=different
 excerpt=''.join(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins.values() if any(a<=i.address<b for a,b in SPANS))
 records={'target_sha256':DIGEST,'bodies':bodies,'slots':{hex(k):list(map(hex,v)) for k,v in SLOTS.items()},'cases':len(cases),'fixture_sha256':hashlib.sha256(fixtures.encode()).hexdigest(),'result_sha256':hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest(),'visited_reduction_instructions':len(visited),'corruption_controls':killed,'behavioral_mutations':behavioral,'fde_boundary_controls':6,'observations_sha256':hashlib.sha256(excerpt.encode()).hexdigest()}
 if '--write' in sys.argv:
  (P/'records.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text(excerpt, encoding="utf-8")
 else:
  assert json.loads((P/'records.json').read_text(encoding="utf-8"))==records;assert (P/'observations.asm').read_text(encoding="utf-8")==excerpt
 print(json.dumps(records|{'result':'PASS','rustc':rustc,'capstone':capstone.__version__},sort_keys=True))
if __name__=='__main__':main()
