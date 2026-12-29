#!/usr/bin/env python3
"""MIT. Static target inspection; executes only independently authored tests."""
import hashlib,io,json,os,resource,subprocess,sys,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records,uleb
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x29f18a0,0x29f192b
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True

def need(ok,msg):
 if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def stream(b,a):
 ins=list(MD.disasm(b,a));need(sum(i.size for i in ins)==len(b),'complete decode')
 return [[i.address,i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in ins]
def run(cmd,**kw):
 return subprocess.run(cmd,check=True,text=True,capture_output=True,**kw).stdout

def collect():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==PIN,'target SHA256')
 ss=sections(data);_,frames=eh_frame_records(data,ss);fs={f['start']:f for f in frames}
 def off(a,n):
  hits=[s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
  need(len(hits)==1,'VA mapping');s=hits[0];return s['offset']+a-s['address']
 def read(a,n):o=off(a,n);return data[o:o+n]
 f=fs[START];need(f['end']==END,'full target FDE')
 body=read(START,END-START);ins=stream(body,START)
 starts={x[0] for x in ins}
 for i in MD.disasm(body,START):
  if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
   t=i.operands[0].imm
   if START<=t<END:need(t in starts,'CFG boundary')
 p=off(f['lsda'],1);begin=p;need(data[p:p+2]==b'\xff\x9b','LSDA encoding');p+=2
 delta,p=uleb(data,p,len(data));type_end=p+delta;need(data[p]==1,'LSDA ULEB');p+=1
 n,p=uleb(data,p,len(data));limit=p+n;need(limit<=type_end,'LSDA bounds');rows=[]
 while p<limit:
  vals=[]
  for _ in range(4):v,p=uleb(data,p,limit);vals.append(v)
  a,n,l,act=vals;rows.append([START+a,START+a+n,START+l if l else 0,act])
 need(p==limit,'LSDA exact end')
 for a,b,l,_ in rows:need(a in starts and (b in starts or b==END) and (not l or l in starts),'LSDA boundaries')
 ef=ELFFile(io.BytesIO(data));rels={r['r_offset']:r['r_addend'] for r in ef.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 slots={hex(a):rels[a] for a in [0x64df4a0,0x64df6b8,0x64df4c0]}
 # Full source-backed helper, plus the existing constructor's direct-call witness.
 need(fs[0x2a02200]['end']==0x2a02292,'constructor FDE')
 caller=stream(read(0x2a0227c,8),0x2a0227c)
 return {'digest':PIN,'fde':f,'file_offset':off(START,139),'body_sha256':sha(body),
  'instructions':ins,'lsda_rows':rows,'lsda_raw':data[begin:p].hex(),'slots':slots,
  'caller':caller},body

def obligations(r):
 need(r["fde"]["start"]==START and r["fde"]["end"]==END,"FDE extent")
 need(r["instructions"][0][0]==START and sum(len(bytes.fromhex(x[1])) for x in r["instructions"])==END-START,"complete body boundary")
 ins={a:s for a,b,s in r['instructions']}
 expected={
 0x29f18a4:'mov rbx, rdi',0x29f18a7:'cmp dword ptr [rdi + 8], 2',0x29f18ab:'jne 0x29f18e0',
 0x29f18ad:'mov eax, dword ptr [rbx + 0x30]',0x29f18b0:'test eax, eax',0x29f18b2:'je 0x29f18be',
 0x29f18b4:'cmp eax, 2',0x29f18b7:'je 0x29f18e0',0x29f18b9:'cmp eax, 3',0x29f18bc:'jne 0x29f18f3',
 0x29f18be:'lea rdi, [rbx + 0x10]',0x29f18c2:'call 0x2325e00',
 0x29f18c7:'mov rax, qword ptr [rbx + 0x10]',0x29f18cb:'test rax, rax',0x29f18ce:'je 0x29f18e0',
 0x29f18d0:'mov rdi, qword ptr [rbx + 0x18]',0x29f18d4:'imul rsi, rax, 0x38',0x29f18d8:'xor edx, edx',
 0x29f18e0:'add rbx, 0x38',0x29f18e4:'mov rdi, rbx',0x29f18ee:'jmp 0x29eca70',
 0x29f1901:'mov esi, 0x79',0x29f190c:'ud2',0x29f190e:'mov r14, rax',
 0x29f1911:'add rbx, 0x38',0x29f1915:'mov rdi, rbx',0x29f1918:'call 0x29eca70',
 0x29f191d:'mov rdi, r14',0x29f1920:'call 0x63f0a50'}
 for a,s in expected.items():need(ins.get(a)==s,f'semantic obligation {a:x}')
 decoded={i.address:i for i in MD.disasm(bytes.fromhex(''.join(x[1] for x in r['instructions'])),START)}
 for a,t in {0x29f18da:0x64df4a0,0x29f18f3:0x602708,0x29f18fa:0x64450b8,
             0x29f1906:0x64df6b8,0x29f1925:0x64df4c0}.items():
  i=decoded[a];m=[o.mem for o in i.operands if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP]
  need(len(m)==1 and i.address+i.size+m[0].disp==t,f'external reference {a:x}')
 need(r['slots']=={'0x64df4a0':0x635de30,'0x64df6b8':0x1680e80,'0x64df4c0':0x1680cab},'slot bindings')
 for pc,dest in [(0x29f18c2,0),(0x29f18da,0),(0x29f1906,0x29f190e),(0x29f1918,0x29f1925)]:
  hits=[x for x in r['lsda_rows'] if x[0]<=pc<x[1]]
  need(len(hits)<=1 and (hits[0][2] if hits else 0)==dest,f'exception edge {pc:x}')
 need(r['caller'][0][2]=='mov rdi, rsp' and r['caller'][1][2]=='call 0x29f18a0','constructor stack receiver')

def fixtures():
 # These finite traces expand the branch/width/exception obligations checked above.
 # They are a static contract oracle, not execution or emulation of captured code.
 rows=[]
 for outer in [0,1,2,3,0xffffffff]:
  for inner in [0,1,2,3,4,0xffffffff]:
   for cap in [0,1,2,(1<<63),(1<<64)-1]:
    for throw in [0,1,2]:
     for replacement in [None,0,7]:
      events=[];err=False
      if outer==2 and inner not in [0,2,3]:
       if throw==1:continue # separately tested double unwind must abort
       events=['diagnostic','io@56'];err=True
      elif outer==2 and inner in [0,3]:
       events=['frames@16']
       if throw==2:err=True
       else:
        c=cap if replacement is None else replacement
        if c:events.append('free:'+str((c*56)&((1<<64)-1)))
        events.append('io@56');err=throw==1
      else:events=['io@56'];err=throw==1
      rows.append('|'.join(map(str,[outer,inner,cap,throw,'-' if replacement is None else replacement,int(err),','.join(events)])))
 return '\n'.join(rows)+'\n'

def main():
 os.chdir(ROOT);r,body=collect();obligations(r)
 if '--record' in sys.argv:
  (HERE/'observations.json').write_text(json.dumps(r,indent=2)+'\n', encoding="utf-8")
 saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8"));need(r==saved,'saved original observations')
 # Reject every byte mutation with full decoded records; semantic checks run first.
 controls=0
 for k in range(len(body)):
  altered=bytearray(body);altered[k]^=1
  try:
   m=dict(r);m['instructions']=stream(altered,START);obligations(m)
   need(m['instructions']==saved['instructions'],'full decoded body')
  except (ValueError,KeyError):controls+=1;continue
  raise AssertionError(f'accepted changed byte {k}')
 for short in [body[:-1],body[1:]]:
  try:
   m=dict(r);m['instructions']=stream(short,START);obligations(m)
  except (ValueError,KeyError):controls+=1;continue
  raise AssertionError('truncation accepted')
 for key in r['slots']:
  m=dict(r);m['slots']=dict(r['slots']);m['slots'][key]+=1
  try:obligations(m)
  except ValueError:controls+=1;continue
  raise AssertionError('redirect accepted')
 work=ROOT/'work/round8-11';work.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='temporary-drop-',dir=work) as tmp:
  tmp=Path(tmp);objs=[];cmds=[]
  for n in range(2):
   d=tmp/str(n);d.mkdir();obj=d/'model.o';source_copy=d/'temporary_drop.rs';source_copy.write_bytes((HERE/'temporary_drop.rs').read_bytes())
   cmd=['rustc','--edition=2024','--crate-type=lib','--crate-name=temporary_drop','--emit=obj','-C','opt-level=3','-C','panic=unwind','-C','relocation-model=pic',str(source_copy),'-o',str(obj)]
   run(cmd);cmds.append([x.replace(str(source_copy),'<fresh-dir>/temporary_drop.rs') for x in cmd[:-2]]+['-o','<fresh-dir>/model.o']);objs.append(obj)
  need(objs[0].read_bytes()==objs[1].read_bytes(),'fresh object determinism')
  elf=ELFFile(io.BytesIO(objs[0].read_bytes()));sec=elf.get_section_by_name('.text.cleanup_temporary');compiled=sec.data()
  relocsec=elf.get_section_by_name('.rela.text.cleanup_temporary');syms=elf.get_section(relocsec['sh_link'])
  relocs=[{'offset':q['r_offset'],'kind':q['r_info_type'],'addend':q['r_addend'],'symbol':syms.get_symbol(q['r_info_sym']).name} for q in relocsec.iter_relocations()]
  symbol=elf.get_section_by_name('.symtab').get_symbol_by_name('cleanup_temporary')[0]
  need(symbol['st_size']==len(compiled),'complete source symbol extent')
  lsda=elf.get_section_by_name('.gcc_except_table.cleanup_temporary').data()
  need(lsda[:2]==b'\xff\x9b','source LSDA encoding');p=2
  _,p=uleb(lsda,p,len(lsda));need(lsda[p]==1,'source call site encoding');p+=1
  n,p=uleb(lsda,p,len(lsda));limit=p+n;source_rows=[]
  while p<limit:
   v=[]
   for _ in range(4):x,p=uleb(lsda,p,limit);v.append(x)
   source_rows.append([v[0],v[0]+v[1],v[2],v[3]])
  for pc,landing in [(0x25,0),(0x48,0),(0x7b,0x7f),(0x89,0x97)]:
   hits=[x for x in source_rows if x[0]<=pc<x[1]]
   need(len(hits)==1 and hits[0][2]==landing,'source exception ownership')
  cases=tmp/'cases.txt';cases.write_text(fixtures(), encoding="utf-8");test=tmp/'tests'
  run(['rustc','--edition=2024','--test','-C','opt-level=3','-C','panic=unwind',str(HERE/'temporary_drop.rs'),'-o',str(test)])
  env=dict(os.environ,TEMP_DROP_CASES=str(cases))
  out=run([str(test),'--exact','checks::target_derived_cases','--test-threads=1'],env=env)
  def no_core():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
  double=subprocess.run([str(test),'--exact','checks::double_unwind','--test-threads=1'],env=dict(env,TEMP_DROP_DOUBLE='1'),capture_output=True,text=True,preexec_fn=no_core)
  need(double.returncode==-6,'independent double unwind SIGABRT')
  mutations=[
   ('capacity_reload', '0 | 3 => { drop_frames(p.add(16));\n    let cap=p.add(16).cast::<usize>().read();',
    '0 | 3 => { let cap=p.add(16).cast::<usize>().read(); drop_frames(p.add(16));'),
   ('element_size','cap.wrapping_mul(56)','cap.wrapping_mul(55)'),
   ('zero_capacity','if cap != 0','if true'),
   ('outer_tag','read() == 2','read() == 3'),
   ('missing_unwind_drop','let _io = IoGuard(p); DIAGNOSTIC','let io = IoGuard(p); std::mem::forget(io); DIAGNOSTIC'),
  ]
  source=(HERE/'temporary_drop.rs').read_text(encoding="utf-8");rejected=[]
  for name,old,new in mutations:
   need(source.count(old)==1,'unique source mutation')
   altered=tmp/(name+'.rs');altered.write_text(source.replace(old,new), encoding="utf-8")
   exe=tmp/name
   run(['rustc','--edition=2024','--test','-C','opt-level=3',str(altered),'-o',str(exe)])
   bad=subprocess.run([str(exe),'--exact','checks::target_derived_cases','--test-threads=1'],env=env,capture_output=True,text=True)
   need(bad.returncode==101,'source mutation must fail assertion '+name);rejected.append(name)
  result={'target_bytes' :len(body),'source_bytes':len(compiled),'comparison':'extent-mismatch','identity_credit':0,
   'source_lsda_rows':source_rows,'source_mutations_rejected':rejected,
   'source_sha256':sha((HERE/'temporary_drop.rs').read_bytes()),'object_sha256':sha(objs[0].read_bytes()),
   'source_body_sha256':sha(compiled),'two_build_objects_equal':True,'relocations':relocs,
   'target_trace_cases':len(fixtures().splitlines()),'controls':controls,'double_unwind_returncode':double.returncode,
   'rustc':run(['rustc','--version']).strip(),'capstone':capstone.__version__,
   'commands':cmds,'independent_trace_test_passed':True}
  # Portable report omits absolute checkout and fresh directory coordinates.
  result['commands']=[[x.replace(str(HERE),str(HERE.relative_to(ROOT))) for x in c] for c in cmds]
  (work/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
  raw='TARGET full FDE\n'+'\n'.join(f'{a:08x} {b:24} {s}'.rstrip() for a,b,s in r['instructions'])+'\n\nSOURCE complete symbol\n'+run(['objdump','-dr',str(objs[0])]).replace(str(objs[0]),'<fresh-dir>/model.o')
  if '--record' in sys.argv:
   (HERE/'raw.txt').write_text(raw, encoding="utf-8")
   (HERE/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
  else:
   need(json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))==result,'saved fresh-build comparison')
  print(json.dumps({k:result[k] for k in ['target_bytes','source_bytes','comparison','identity_credit','two_build_objects_equal','target_trace_cases','controls','double_unwind_returncode']},indent=2))
  print(out.strip())
if __name__=='__main__':main()
