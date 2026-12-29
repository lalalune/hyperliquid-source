#!/usr/bin/env python3
"""MIT. Offline #115 tree materializer evidence replay; no target execution."""
import hashlib,io,json,re,subprocess,sys,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
BASE=0x5ba3a60
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);D.detail=True

def need(x,msg):
 if not x:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a):return subprocess.check_output(a,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
class Image:
 def __init__(self,b):self.b=b;self.e=ELFFile(io.BytesIO(b))
 def read(self,a,n):
  ss=[s for s in self.e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
  need(len(ss)==1,'unique file-backed VA mapping');s=ss[0];o=s['sh_offset']+a-s['sh_addr'];return o,self.b[o:o+n]
 def get(self,a,n):return self.read(a,n)[1]
def rows(b,a=0):
 r=list(D.disasm(b,a));need(sum(i.size for i in r)==len(b),'complete decode');return r
def text(i):return (i.mnemonic+' '+i.op_str).rstrip()
def obj(p):
 e=ELFFile(io.BytesIO(p.read_bytes()));syms=e.get_section_by_name('.symtab')
 s,=[s for s in syms.iter_symbols() if s.name=='materialize'];need(s['st_value']==0,'section-aligned symbol')
 sec=e.get_section(s['st_shndx']);size=s['st_size'];rels=[]
 for rs in e.iter_sections():
  if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx']:
   for r in rs.iter_relocations():
    sym=syms.get_symbol(r['r_info_sym']);name=sym.name
    if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
    role=next((role for needle,role in [('dying_next','next'),('drop_in_place','drop_iter'),('handle_error','alloc_error'),('panic_in_cleanup','panic_cleanup'),('no_alloc_shim','alloc_shim'),('do_reserve_and_handle','reserve')] if needle in name),name)
    rels.append([r['r_offset'],r['r_info_type'],r['r_addend'],role])
 helpers={}
 for s in e.iter_sections():
  if s.name.startswith('.text.') and any(k in s.name for k in ['dying_next','drop_in_place','do_reserve_and_handle']):
   role='next' if 'dying_next' in s.name else 'drop_iter' if 'drop_in_place' in s.name else 'reserve'
   helpers[role]={'size':len(s.data()),'sha256':sha(s.data())}
 return sec.data()[:size],rels,e.get_section_by_name('.gcc_except_table.materialize').data(),helpers
# Each pair includes all instructions; only NOP encodings are discarded.
PAIRS=[(0x67,0xc2,0x6a,0xc4),(0xc2,0x159,0xc4,0x153),(0x159,0x15e,0x153,0x158),(0x183,0x197,0x193,0x1a6),(0x223,0x24a,0x1fc,0x222)]
def canon(i,source,rels):
 m,o=i.mnemonic,i.op_str
 if m=='nop':return None
 if m=='call':
  if source:
   rr=[r for r in rels if i.address<=r[0]<i.address+i.size];need(len(rr)==1,'unique source call relocation');r=rr[0]
   need(r[2]==-4 and r[0]==i.address+i.size-4 and bytes(i.bytes[-4:])==b'\0'*4,'relocation operand')
   need(r[1]==(9 if i.size==6 else 4),'relocation kind')
   return 'call '+r[3]
  op=i.operands[0]
  if op.type==capstone.x86.X86_OP_IMM:
   a=(BASE+op.imm)&((1<<64)-1);need(a in [0x51da3a0,0x63f0a50],'paired direct call target');return 'call '+('next' if a==0x51da3a0 else '_Unwind_Resume')
  need(op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP,'RIP allocator')
  need(BASE+i.address+i.size+op.mem.disp==0x64df4a0,'dealloc slot');return 'call sdallocx'
 if m.startswith('j'):
  labels=({0x1b7:'reserve',0x153:'done',0x110:'copy',0x263:'resume'} if source else {0x1a8:'reserve',0x159:'done',0x110:'copy',0x273:'resume'})
  need(i.operands[0].imm in labels,'paired branch destination');return m+' '+labels[i.operands[0].imm]
 def stack(mt):
  x=int(mt.group(1) or '0',0)
  ranges=([(0,24,'vec'),(0x18,24,'item'),(0x30,72,'iter'),(0x80,72,'backup')] if source else [(8,24,'vec'),(0x20,72,'iter'),(0x70,24,'item'),(0x88,24,'item'),(0xa0,72,'backup')])
  for a,n,name in ranges:
   if a<=x<a+n:return '['+name+'+'+str(x-a)+']'
  raise ValueError('unmapped stack offset')
 o=re.sub(r'\[rsp(?: \+ (0x[0-9a-f]+|[0-9]+))?\]',stack,o)
 if i.address<(0xc4 if source else 0xc2):o=re.sub(r'\br12\b' if source else r'\br15\b','capacity',o)
 return m+' '+o

def compare(tb,sb,rels):
 need(len(tb)==641 and len(sb)==631,'full extents')
 tr,sr=rows(tb),rows(sb);nt=ns=ni=0
 for a,b,c,d in PAIRS:
  t=[i for i in tr if a<=i.address<b];s=[i for i in sr if c<=i.address<d]
  need(t[0].address==a and t[-1].address+t[-1].size==b and s[0].address==c and s[-1].address+s[-1].size==d,'pair boundaries')
  tc=[canon(i,False,[]) for i in t];sc=[canon(i,True,rels) for i in s]
  need([x for x in tc if x is not None]==[x for x in sc if x is not None],f'paired region {a:x}: {tc} != {sc}')
  nt+=b-a;ns+=d-c;ni+=sum(x is not None for x in tc)
 return nt,ns,ni

def static_facts(tb):
 rr=rows(tb,BASE);r={i.address-BASE:text(i) for i in rr}
 facts={0x10:'mov r14, rsi',0x13:'mov r15, qword ptr [rsi + 0x40]',0x17:'lea rax, [r15*8]',0x1f:'lea rsi, [rax + rax*2]',0x23:'movabs rax, 0x555555555555555',0x2d:'cmp r15, rax',0x30:'jbe 0x5ba3a9c',0x32:'xor edi, edi',0x3a:'ud2',0x3f:'test rsi, rsi',0x42:'je 0x5ba3abf',0x44:'mov r12, rsi',0x47:'mov rdi, rsi',0x50:'test rax, rax',0x53:'jne 0x5ba3ac7',0x55:'mov edi, 8',0x5a:'mov rsi, r12',0x5d:'jmp 0x5ba3a94',0x5f:'mov eax, 8',0x64:'xor r15d, r15d',0x15e:'lea r14, [rsp + 0x70]',0x163:'lea r15, [rsp + 0x20]',0x1a8:'lea rdi, [rsp + 8]',0x1ad:'mov ecx, 8',0x1b2:'mov r8d, 0x18',0x1b8:'xor esi, esi',0x1ba:'call 0x5963a10',0x1bf:'mov rax, qword ptr [rsp + 0x10]',0x1c4:'mov r12, qword ptr [rsp + 0x18]',0x1c9:'jmp 0x5ba3b25',0x1ce:'mov rbx, rax',0x1d1:'lea r14, [rsp + 0x20]',0x1d6:'lea r15, [rsp + 0xa0]',0x1f1:'jmp 0x5ba3c83',0x1f9:'mov rbx, rax',0x1fc:'jmp 0x5ba3c83',0x1fe:'mov rbx, rax',0x201:'lea r14, [rsp + 0x70]',0x206:'lea r15, [rsp + 0x20]',0x250:'mov rbx, rax',0x253:'lea r15, [rsp + 0x20]',0x273:'mov rdi, rbx',0x276:'call 0x63f0a50'}
 for a,t in facts.items():need(r.get(a)==t,f'static fact {a:x}')
 # Every target drain loop and its receiver/output are pinned, including exceptional paths.
 for a,z,receiver,out in [(0x170,0x183,'r15','r14'),(0x1de,0x1f1,'r15','r14'),(0x210,0x223,'r15','r14'),(0x260,0x273,'r14','r15')]:
  seq=[text(i) for i in rr if BASE+a<=i.address<BASE+z]
  off=0x70 if a in [0x170,0x210] else 0x20
  need(seq==[f'mov rdi, {out}',f'mov rsi, {receiver}','call 0x51da3a0',f'cmp qword ptr [rsp + {hex(off)}], 0',f'jne {hex(BASE+a)}'],'full drain loop')
 calls=[]
 for i in rr:
  if i.mnemonic=='call':
   op=i.operands[0];dest=op.imm if op.type==capstone.x86.X86_OP_IMM else i.address+i.size+op.mem.disp
   calls.append([i.address-BASE,dest])
 expected=[(0x34,0x64df498),(0x4a,0x64df480),(0x116,0x51da3a0),(0x176,0x51da3a0),(0x1ba,0x5963a10),(0x1e4,0x51da3a0),(0x1f3,0x64df4c0),(0x216,0x51da3a0),(0x23c,0x64df4a0),(0x245,0x63f0a50),(0x24a,0x64df4c0),(0x266,0x51da3a0),(0x276,0x63f0a50),(0x27b,0x64df4c0)]
 need(calls==[list(x) for x in expected],'complete target call census')
 return facts,calls

def main():
 im=Image((ROOT/'artifacts/node/115/hl-node').read_bytes());need(sha(im.b)==PIN,'full target digest')
 _,fs=eh_frame_records(im.b);f,=[f for f in fs if f['start']==BASE];need(f['end']==BASE+641,'complete FDE')
 tb=im.get(BASE,641);facts,calls=static_facts(tb)
 ls,entries=_decode_lsda(im.read,f['lsda'],BASE)
 want=[(0x34,6,0x250,0),(0x110,11,0x1fe,0),(0x170,11,0x1f9,0),(0x1a8,23,0x1ce,0),(0x1de,11,0x1f3,1),(0x210,11,0x24a,1),(0x21b,69,-BASE,0),(0x260,11,0x27b,1),(0x26b,22,-BASE,0)]
 need(entries==[(BASE+a,n,BASE+p,k) for a,n,p,k in want],'complete target LSDA')
 boundary=0
 def route(table,pc):return [(p,k) for a,n,p,k in table if a<=pc<a+n]
 for a,n,p,k in entries:
  if not p:continue
  for x,inside in [(a-1,False),(a,True),(a+n-1,True),(a+n,False)]:
   need(((p,k) in route(entries,x))==inside,'LSDA route half-open boundary');boundary+=1
 lsda_mutants=0
 for idx,(a,n,p,k) in enumerate(entries):
  if p:
   bad=entries[:];bad[idx]=(a,n,p+1,k)
   need(route(bad,a)!=route(entries,a),'changed cleanup destination');lsda_mutants+=1
 # Real caller edge decoded from the complete owner's FDE.
 owner,=[x for x in fs if x['start']==0x518e690]
 cr=rows(im.get(owner['start'],owner['end']-owner['start']),owner['start'])
 for reg,expected in [(capstone.x86.X86_REG_RBP,[(0x518e869,'lea rbp, [rsp + 0x20]')]),(capstone.x86.X86_REG_RBX,[(0x518e6aa,'mov rbx, rdi')])]:
  need([(i.address,text(i)) for i in cr if reg in i.regs_access()[1] and i.mnemonic!='pop']==expected,'owner receiver/iterator address liveness')
 edge,=[i for i in cr if i.address==0x518ea6b];need(text(edge)=='call 0x5ba3a60','level caller xref')
 caller=im.get(0x518ea03,0x518ea9c-0x518ea03)
 rels=[]
 for r in im.e.get_section_by_name('.rela.dyn').iter_relocations():
  if r['r_offset'] in [0x64df480,0x64df498,0x64df4a0,0x64df4c0]:rels.append([r['r_offset'],r['r_info_type'],r['r_addend']])
 need(rels==[[0x64df480,8,104159280],[0x64df498,8,21095012],[0x64df4a0,8,104193584],[0x64df4c0,8,23596203]],'target call-slot relocations')
 next_f,=[x for x in fs if x['start']==0x51da3a0]
 helper={'fde':next_f,'sha256':sha(im.get(next_f['start'],next_f['end']-next_f['start']))}
 with tempfile.TemporaryDirectory(prefix='tree-materialize-',dir=ROOT/'work') as td:
  td=Path(td);builds=[]
  for k in range(2):
   p=td/f'b{k}.o';run('rustc','--crate-name','materialize','--crate-type','lib','--edition','2021','-C','opt-level=3','-C','panic=unwind','--emit=obj',str(HERE/'candidate.rs'),'-o',str(p));builds.append(obj(p))
  need(builds[0]==builds[1],'two deterministic builds');sb,sr,sls,sh=builds[0]
  count=compare(tb,sb,sr)
  _,se=_decode_lsda(lambda a,n:(a-4096,sls[a-4096:a-4096+n]),4096,0)
  for pc,pad in [(0x37,0x228),(0x116,0x1ef),(0x162,0x1e8),(0x186,0x1ea),(0x1bc,0x1d0)]:
   need(route(se,pc)==[(pad,0)],'source primary unwind route')
  sd={i.address:text(i) for i in rows(sb)}
  for a,t in {0x1d0:'mov rbx, rax',0x1d3:'lea rdi, [rsp + 0x80]',0x1e0:'jmp 0x1fc',0x1e8:'jmp 0x1ea',0x1ea:'mov rbx, rax',0x1ed:'jmp 0x1fc',0x1ef:'mov rbx, rax',0x1f2:'lea rdi, [rsp + 0x30]',0x228:'mov rbx, rax',0x22b:'lea rdi, [rsp + 0x30]',0x230:'mov rsi, r14'}.items():
   need(sd[a]==t,'source unwind scaffold')
  need([r[3] for r in sr if r[0] in [0x1dc,0x1f8]]==['drop_iter','drop_iter'],'source outlined iterator cleanup')
  rejected=0;accepted=[]
  # Mutate each byte in compared blocks with original digests deliberately bypassed.
  for source,body in [(False,tb),(True,sb)]:
   offsets=sorted({i for a,b,c,d in PAIRS for i in range(c if source else a,d if source else b)})
   for off in offsets:
    bb=bytearray(body);bb[off]^=1
    try:compare(tb if source else bytes(bb),bytes(bb) if source else sb,sr)
    except (ValueError,IndexError):rejected+=1
    else:accepted.append(['source' if source else 'target',hex(off)])
  reloc_controls=0
  for idx,r in enumerate(sr):
   if any(c<=r[0]<d for _,_,c,d in PAIRS):
    bad=[x[:] for x in sr];bad[idx][1]=1
    try:compare(tb,sb,bad)
    except ValueError:reloc_controls+=1
    else:raise ValueError('changed relocation accepted')
  # Pin remaining selected static branches independently of raw hashes.
  fact_controls=0
  for off in facts:
   i=next(i for i in rows(tb) if i.address==off);bb=bytearray(tb);bb[off+i.size-1]^=1
   try:static_facts(bytes(bb))
   except (ValueError,IndexError):fact_controls+=1
   else:raise ValueError('static operand mutation accepted')
  limit=((1<<63)-1)//24;need(limit==0x555555555555555,'allocation threshold certificate')
  bounds=[]
  for n in [0,1,31,32,limit-1,limit,limit+1,(1<<63)-1,(1<<64)-1]:
   fits=n<=limit;need(fits==(n*24<1<<63),'allocation boundary');bounds.append([n,fits])
  records={'target':PIN,'fde':f,'file_offset':im.read(BASE,641)[0],'target_body_hex':tb.hex(),'target_sha256':sha(tb),'lsda':ls,'call_census':calls,'static_facts':{hex(k):v for k,v in facts.items()},'caller':{'va':hex(0x518ea03),'bytes':caller.hex(),'owner_fde':owner},'target_relocations':rels,'target_next':helper,'source':{'size':len(sb),'sha256':sha(sb),'body_hex':sb.hex(),'relocations':sr,'lsda_hex':sls.hex(),'lsda_entries':se,'helpers':sh},'paired_regions':PAIRS,'comparison':count,'controls':{'rejected':rejected,'accepted_equivalent':accepted,'relocation_kinds':reloc_controls,'static_operands':fact_controls,'lsda_endpoints':boundary,'lsda_pad_mutants':lsda_mutants,'allocation_boundaries':bounds},'versions':{'rustc':run('rustc','--version').strip(),'python':sys.version.split()[0],'capstone':capstone.__version__},'parsers':{p:sha((ROOT/'tools'/p).read_bytes()) for p in ['fde_extents.py','grow_family_panic_static.py']}}
  if '--capture' in sys.argv:(HERE/'records.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
  else:need(json.loads((HERE/'records.json').read_text(encoding="utf-8"))==json.loads(json.dumps(records)),'retained evidence replay')
  print(f'target {PIN}; full FDE 641 bytes; source {len(sb)} bytes; raw identity FALSE')
  print(f'two builds identical; paired target/source bytes and non-NOP instructions: {count}')
  print(f'byte controls rejected={rejected}; equivalent accepted={accepted}; relocation controls={reloc_controls}; static operand controls={fact_controls}; LSDA endpoint controls={boundary}; changed pads={lsda_mutants}; allocation boundaries={len(bounds)}')
  print('target next size='+str(helper['fde']['end']-helper['fde']['start'])+'; source next size='+str(sh['next']['size'])+'; helper identity NOT established')
  exe=td/'tests';run('rustc','--crate-name','materialize','--edition','2021','--test','-C','opt-level=2',str(HERE/'candidate.rs'),'-o',str(exe));print(run(str(exe),'--test-threads=1','--nocapture'))
  for name,old,new in [('reverse','iter.collect()','iter.rev().collect()'),('omit','iter.collect()','iter.skip(1).collect()')]:
   s=(HERE/'candidate.rs').read_text(encoding="utf-8");need(old in s,'mutant anchor');p=td/(name+'.rs');p.write_text(s.replace(old,new), encoding="utf-8");exe=td/name
   run('rustc','--crate-name','materialize','--edition','2021','--test','-C','opt-level=2',str(p),'-o',str(exe))
   q=subprocess.run([str(exe),'--test-threads=1'],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
   need(q.returncode!=0 and 'tests::consuming_materialization ... FAILED' in q.stdout,'compiled mutant rejected by ownership/content test');print('compiled '+name+' mutant rejected')
 print('PASS: bounded comparison and ownership evidence; full helper/allocator/unwind identity remain open')
if __name__=='__main__':main()
