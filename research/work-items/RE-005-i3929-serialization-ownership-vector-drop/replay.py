#!/usr/bin/env python3
"""MIT. Static evidence replay; never executes captured code. Run from any cwd."""
import argparse, hashlib, io, json, pathlib, sys
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x57d8340,0x57d8440
MD=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);MD.detail=True

def uleb(b,p,end):
 v=0
 for shift in range(0,70,7):
  assert p<end,'truncated ULEB'
  c=b[p];p+=1;v|=(c&127)<<shift
  if c<128:return v,p
 raise AssertionError('oversized ULEB')

def lsda(b,start,end):
 # Encoding and action interpretation follow the predecessor exception-edges
 # packet, rechecked independently for this different FDE and table.
 assert b[:2]==bytes.fromhex('ff9b')
 n,p=uleb(b,2,len(b));types=p+n
 assert b[p]==1;p+=1
 n,p=uleb(b,p,len(b));stop=p+n
 assert stop<=len(b) and types<len(b)
 rows=[]
 while p<stop:
  vals=[]
  for _ in range(4):v,p=uleb(b,p,stop);vals.append(v)
  a,n,l,action=vals
  assert n>0 and start<=start+a<start+a+n<=end
  assert not l or start<=start+l<end
  rows.append((start+a,start+a+n,start+l if l else None,action))
 assert p==stop and b[stop:types+1]==bytes.fromhex('7f000000')
 assert all(x[1]<=y[0] for x,y in zip(rows,rows[1:]))
 return rows,types+1

def graph(ins,rows):
 code={i.address:i for i in ins};edges=[]
 for i in ins:
  a=i.address;n=a+i.size;succ=[]
  if i.group(cs.CS_GRP_CALL):
   if a not in (0x57d8403,0x57d843a) and n in code:succ.append((n,'normal'))
   succ += [(l,'exception') for s,e,l,k in rows if s<=a<e and l is not None]
  elif i.group(cs.CS_GRP_JUMP):
   if i.operands[0].type==X86_OP_IMM:
    assert i.operands[0].imm in code
    succ.append((i.operands[0].imm,'normal'))
   if i.mnemonic!='jmp':succ.append((n,'normal'))
  elif not i.group(cs.CS_GRP_RET) and n in code:succ.append((n,'normal'))
  for z,k in succ:assert z in code;edges.append((a,z,k))
 states={START:frozenset({'entry'})};todo=[START]
 while todo:
  a=todo.pop();i=code[a];v=states[a]
  if any(i.reg_name(r) in ('rbp','ebp','bp','bpl') for r in i.regs_access()[1]):
   v=frozenset({'unknown'})
   if i.mnemonic=='mov' and i.op_str.startswith('rbp,') and i.operands[1].type==X86_OP_MEM and i.operands[1].mem.base==X86_REG_RIP:
    v=frozenset({hex(a+i.size+i.operands[1].mem.disp)})
  for x,z,k in edges:
   if x==a:
    joined=states.get(z,frozenset())|v
    if joined!=states.get(z):states[z]=joined;todo.append(z)
 return states,edges

SHAPE={
0x57d834b:('mov','r14, rdi'),0x57d8356:('test','rax, rax'),0x57d83a6:('test','rax, rax'),0x57d83e7:('test','rax, rax'),
0x57d834e:('mov','rbx, qword ptr [rdi + 8]'),0x57d8352:('mov','rax, qword ptr [rdi + 0x10]'),
0x57d8359:('je','0x57d83a3'),0x57d835b:('mov','r13d, 1'),0x57d8361:('sub','r13, rax'),
0x57d8364:('mov','r15, 0xffffffffffffffb8'),0x57d836b:('mov','r12d, 0x20'),
0x57d8380:('add','r15, -0x28'),0x57d8384:('inc','r13'),0x57d8387:('add','r12, 0x28'),
0x57d838b:('cmp','r13, 1'),0x57d838f:('je','0x57d83a3'),
0x57d8391:('mov','rax, qword ptr [rbx + r12]'),0x57d8395:('lock dec','qword ptr [rax]'),
0x57d8399:('jne','0x57d8380'),0x57d839b:('lea','rdi, [rbx + r12]'),0x57d839f:('call','rbp'),
0x57d83a3:('mov','rax, qword ptr [r14]'),0x57d83a9:('je','0x57d83cc'),
0x57d83ab:('shl','rax, 3'),0x57d83af:('lea','rsi, [rax + rax*4]'),0x57d83b3:('mov','rdi, rbx'),0x57d83b6:('xor','edx, edx'),
0x57d83db:('mov','qword ptr [rsp], rax'),0x57d83df:('test','r13, r13'),0x57d83e2:('jne','0x57d8408'),
0x57d83e4:('mov','rax, qword ptr [r14]'),0x57d83ea:('je','0x57d83ff'),
0x57d83ec:('shl','rax, 3'),0x57d83f0:('lea','rsi, [rax + rax*4]'),0x57d83f4:('mov','rdi, rbx'),0x57d83f7:('xor','edx, edx'),
0x57d83ff:('mov','rdi, qword ptr [rsp]'),0x57d8403:('call','0x63f0a50'),
0x57d8408:('mov','r12, rbx'),0x57d840b:('sub','r12, r15'),0x57d840e:('neg','r13'),
0x57d8420:('add','r12, 0x28'),0x57d8424:('dec','r13'),0x57d8427:('je','0x57d83e4'),
0x57d8429:('mov','rax, qword ptr [r12]'),0x57d842d:('lock dec','qword ptr [rax]'),
0x57d8431:('jne','0x57d8420'),0x57d8433:('mov','rdi, r12'),0x57d8436:('call','rbp')}

def validate(body,rows):
 ins=list(MD.disasm(body,START));code={i.address:i for i in ins}
 assert sum(i.size for i in ins)==END-START
 for a,pair in SHAPE.items():assert (code[a].mnemonic,code[a].op_str)==pair,(hex(a),code[a].op_str)
 assert rows==[(0x57d839f,0x57d83a1,0x57d83db,0),(0x57d83a1,0x57d8433,None,0),(0x57d8433,0x57d8438,0x57d843a,1)]
 for s,e,l,k in rows:assert s in code and (e in code or e==END) and (l is None or l in code)
 states,edges=graph(ins,rows)
 for a in (0x57d839f,0x57d8436):assert states[a]==frozenset({'0x64e4cb8'})
 assert [x for x in edges if x[2]=='exception']==[(0x57d839f,0x57d83db,'exception'),(0x57d8436,0x57d843a,'exception')]
 return ins,edges

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
 b=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(b).hexdigest()==DIGEST
 elf=ELFFile(io.BytesIO(b))
 def off(a,n):
  for s in elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a<a+n<=s['sh_addr']+s['sh_size']:return s['sh_offset']+a-s['sh_addr']
  raise AssertionError('VA outside file-backed section')
 def raw(a,n):p=off(a,n);return b[p:p+n]
 _,fs=eh_frame_records(b);fs={f['start']:f for f in fs};f=fs[START]
 assert f['end']==END and f['lsda']==0x3ce600
 body=raw(START,END-START);lb=raw(f['lsda'],25);rows,n=lsda(lb,START,END);assert n==25
 ins,edges=validate(body,rows)
 rel={}
 for s in elf.iter_sections():
  if s['sh_type']=='SHT_RELA':
   syms=elf.get_section(s['sh_link'])
   for r in s.iter_relocations():
    rel[r['r_offset']]=(r['r_info_type'],r['r_addend'],syms.get_symbol(r['r_info_sym']).name)
 expected={0x64e4cb8:(8,0x5a8e7c0,''),0x64df4a0:(8,0x635de30,''),0x64df4c0:(8,0x1680cab,'')}
 for a,v in expected.items():assert rel[a]==v
 code={i.address:i for i in ins}
 for a,slot in [(0x57d83c6,0x64df4a0),(0x57d83f9,0x64df4a0),(0x57d843a,0x64df4c0)]:
  i=code[a];assert i.operands[0].mem.base==X86_REG_RIP and a+i.size+i.operands[0].mem.disp==slot
 plt=next(MD.disasm(raw(0x63f0a50,6),0x63f0a50));assert plt.mnemonic=='jmp'
 slot=plt.address+plt.size+plt.operands[0].mem.disp;assert rel[slot]==(7,0,'_Unwind_Resume')
 caller=fs[0x5824840];assert caller['end']==0x5824b5b
 ci=list(MD.disasm(raw(caller['start'],caller['end']-caller['start']),caller['start']));cc={i.address:i for i in ci}
 cr,cn=lsda(raw(caller['lsda'],64),caller['start'],caller['end'])
 assert next((s,e,l,k) for s,e,l,k in cr if s<=0x58249d4<e)[2:]==(0x5824b20,0)
 caller_shape={0x5824925:('lea','rcx, [rbp*4]'),0x582492d:('add','rcx, rbp'),0x5824947:('movups','xmmword ptr [rax + rcx*8 + 0x10], xmm1'),0x582494c:('movups','xmmword ptr [rax + rcx*8], xmm0'),0x5824930:('mov','rdx, qword ptr [rsp + 0x80]'),0x5824938:('mov','qword ptr [rax + rcx*8 + 0x20], rdx'),0x5824950:('inc','rbp'),0x5824953:('mov','qword ptr [rsp + 0x10], rbp'),0x58249ba:('mov','qword ptr [rsp + 0x80], r13'),0x58249c2:('mov','rbp, qword ptr [rsp + 0x10]'),0x58249c7:('cmp','rbp, qword ptr [rsp]'),0x58249cb:('jne','0x5824920'),0x58249d1:('mov','rdi, rsp'),0x58249da:('jmp','0x5824920'),0x5824b23:('lock dec','qword ptr [r13]'),0x5824b28:('jne','0x5824b45'),0x5824b2a:('lea','rdi, [rsp + 0x80]'),0x5824b45:('mov','rdi, rsp'),0x5824b48:('call','0x57d8340')}
 for a,v in caller_shape.items():assert (cc[a].mnemonic,cc[a].op_str)==v,(hex(a),cc[a].op_str)
 i=cc[0x5824b32];assert i.address+i.size+i.operands[0].mem.disp==0x64e4cb8
 # Growth receives a temporary result pointer, old allocation and sizes;
 # only capacity and allocation pointer are written back into the Vec header.
 assert rel[0x64e5028]==(8,0x5962770,'')
 gf=fs[0x5962770];assert gf['end']==0x59627d4 and gf['lsda'] is None
 gi=list(MD.disasm(raw(gf['start'],100),gf['start']));gc={i.address:i for i in gi}
 assert sum(i.size for i in gi)==100
 growth_shape={0x5962777:('mov','rbx, rdi'),0x596277a:('mov','rsi, qword ptr [rdi]'),0x596278f:('mov','rdx, qword ptr [rdi + 8]'),0x5962793:('mov','rdi, rsp'),0x5962796:('mov','r8d, 8'),0x596279c:('mov','r9d, 0x28'),0x59627a2:('mov','rcx, r14'),0x59627a5:('call','0x5963650'),0x59627ae:('je','0x59627c4'),0x59627b5:('mov','qword ptr [rbx + 8], rax'),0x59627b9:('mov','qword ptr [rbx], r14')}
 for a,v in growth_shape.items():assert (gc[a].mnemonic,gc[a].op_str)==v
 stores=[i for i in gi if any(o.type==X86_OP_MEM and o.access & cs.CS_AC_WRITE for o in i.operands)]
 assert [i.address for i in stores]==[0x59627b5,0x59627b9]
 i=gc[0x59627ce];assert i.address+i.size+i.operands[0].mem.disp==0x64df498
 assert rel[0x64df498]==(8,0x141e264,'')
 controls=[]
 def reject(name,fn):
  try:fn()
  except (AssertionError,KeyError):controls.append(name)
  else:raise AssertionError('accepted corruption '+name)
 for name,a,index in [('wrong_stride',0x57d8387,-1),('wrong_arc_offset',0x57d836b,-1),('wrong_suffix_origin',0x57d8364,-1),('wrong_call_register',0x57d8436,-1),('wrong_release_slot',0x57d8371,3),('wrong_refcount_branch',0x57d8399,0),('wrong_free_scale',0x57d83af,3)]:
  m=bytearray(body);i=code[a];m[a-START+(index if index>=0 else i.size+index)]^=1
  reject(name,lambda m=m:validate(m,rows))
 reject('truncated_body',lambda:validate(body[:-1],rows))
 reject('truncated_lsda',lambda:lsda(lb[:-1],START,END))
 reject('exception_revisits_current',lambda:validate(body,[(s,e,0x57d8391 if l==0x57d83db else l,k) for s,e,l,k in rows]))
 cases=[]
 for count in (0,1,2,7,0x6666,0x6667,(2**63-1)//40):
  for cap in sorted({count,min(count+1,(2**63-1)//40)}):
   assert ((cap<<3)*5)==cap*40
   if not count:cases.append([count,cap,None,0,None]);continue
   for index in sorted({0,count//2,count-1}):
    r13=1-count+index;r15=-72-40*index
    assert -r13==count-index-1
    assert -r15==32+40*(index+1)
    assert -r15+40*(-r13)==32+40*count
    cases.append([count,cap,index,-r13,-r15])
 report={'target_sha256':DIGEST,'fde':f,'file_offset':off(START,256),'body_sha256':hashlib.sha256(body).hexdigest(),'lsda_hex':lb.hex(),'lsda_rows':rows,'cfg_edges':edges,'instruction_count':len(ins),'outbound_slots':{hex(k):v for k,v in expected.items()},'unwind_plt_slot':hex(slot),'caller_fde':caller,'caller_body_sha256':hashlib.sha256(raw(caller['start'],caller['end']-caller['start'])).hexdigest(),'caller_growth_exception':[hex(0x58249d4),hex(0x5824b20)],'growth_fde':gf,'growth_body_sha256':hashlib.sha256(raw(gf['start'],100)).hexdigest(),'growth_header_stores':[hex(i.address) for i in stores],'controls_rejected':controls,'boundary_columns':['length','capacity','throwing_index','suffix_count','suffix_arc_offset'],'boundary_cases':cases,'capstone':cs.__version__}
 selected=ins+gi+[i for i in ci if 0x5824920<=i.address<0x5824958 or 0x58249ba<=i.address<0x58249df or 0x5824b20<=i.address<0x5824b5b]
 outputs={'observations.json':json.dumps(report,indent=2,sort_keys=True)+'\n','instructions.tsv':'\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in selected)+'\n'}
 for name,value in outputs.items():
  if args.write:(P/name).write_text(value, encoding="utf-8")
  else:assert (P/name).read_text(encoding="utf-8")==value,name
 print(f'PASS: full 256-byte destructor, {len(ins)} instructions, 3 LSDA rows, 2 exceptional edges; pending-element separation; {len(cases)} boundary cases; {len(controls)} rejected corruptions')
if __name__=='__main__':main()
