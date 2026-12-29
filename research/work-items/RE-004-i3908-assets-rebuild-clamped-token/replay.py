"""MIT. Static target checks and authored Rust only. Run from repository root."""
from pathlib import Path
import hashlib,io,json,struct,subprocess as sp,tempfile
import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
M=(1<<64)-1;CAP=M//100
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
TARGETS={'clamped':(0x3c49220,0x3c49351),'multiply':(0x434f660,0x434f789),'fallback':(0x3c49360,0x3c49433),'search':(0x45547e0,0x4554901)}
def sha(x):return hashlib.sha256(x).hexdigest()
class Elf:
 def __init__(self,p):
  self.blob=Path(p).read_bytes();self.e=ELFFile(io.BytesIO(self.blob))
  s=self.e.get_section_by_name('.rela.dyn')
  self.reloc={r['r_offset']:r['r_addend'] for r in s.iter_relocations() if r['r_info_type']==8} if s else {}
 def read(self,a,n):
  for s in self.e.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    o=s['sh_offset']+a-s['sh_addr'];return self.blob[o:o+n]
  raise AssertionError(hex(a))
 def pointer(self,a):return self.reloc.get(a,struct.unpack('<Q',self.read(a,8))[0])
 def functions(self):
  out={}
  for s in self.e.get_section_by_name('.symtab').iter_symbols():
   if s['st_info']['type']=='STT_FUNC':out[s.name]=(s['st_value'],s['st_value']+s['st_size'])
  return out

def code(elf,bounds):
 a,b=bounds;body=elf.read(a,b-a);ins=list(md.disasm(body,a));assert sum(x.size for x in ins)==len(body)
 return body,ins

def signatures(elf,bounds,roles):
 body,ins=code(elf,bounds);index={i.address:n for n,i in enumerate(ins)};sig=[];refs=[]
 for i in ins:
  if i.group(cs.CS_GRP_JUMP):
   dest=i.operands[0].imm;assert dest in index;sig.append((i.mnemonic,index[dest]))
  elif i.mnemonic=='call':
   op=i.operands[0]
   if op.type==cs.x86.X86_OP_IMM:dest=op.imm;slot=None
   else:
    assert op.type==cs.x86.X86_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP
    slot=i.address+i.size+op.mem.disp;dest=elf.pointer(slot)
   assert dest in roles,(hex(i.address),hex(dest))
   sig.append(('call',roles[dest]));refs.append([hex(i.address),hex(dest),roles[dest],None if slot is None else hex(slot)])
  elif i.mnemonic=='lea' and any(o.type==cs.x86.X86_OP_MEM and o.mem.base==cs.x86.X86_REG_RIP for o in i.operands):
   dest=i.address+i.size+i.operands[-1].mem.disp
   # Panic Location: line/path differs in independently authored source.
   raw=elf.read(dest,24);_,length,line,col=struct.unpack('<QQII',raw);ptr=elf.pointer(dest)
   assert 0<length<512;path=elf.read(ptr,length).decode()
   sig.append(('location',i.reg_name(i.operands[0].reg)));refs.append([hex(i.address),hex(dest),'Location',path,line,col])
  else:sig.append((i.mnemonic,i.op_str))
 return sig,refs

def rejected(f):
 try:f()
 except AssertionError:return
 raise AssertionError('control accepted')

def oracle(row,mutant=None):
 q,t,p,hit,w0,s,w,n=row[:8]
 if not hit:
  if n==0 or t>=n or w0<s or w0-s>19:return 'error'
  p=10**(w0-s)
 if t==0:d=1
 else:
  if t>=n or w<s or w-s>19:return 'error'
  d=10**(w-s)
 prod=q*p
 result=(prod-(q%d)*p if prod>M else prod)//d
 if mutant=='wide':result=prod//d
 if mutant=='zero_is_absent' and hit and p==0:return oracle((q,t,p,0,w0,s,w,n))
 if result>M:return str(q)
 accept=result<=CAP if mutant=='inclusive' else result<CAP
 return str(result if accept else q)

def corpus():
 rows=[]
 for s in range(256):
  for w in range(256):rows.append((1234567,1,17,1,6,s,w,2))
 for d in range(20):
  for q in [0,1,2,9,10,11,2**32-1,2**32,2**63+1,CAP-1,CAP,CAP+1,M]:
   for p in [0,1,2,3,10,100,CAP-1,CAP,CAP+1,M]:
    for hit in (0,1):rows.append((q,1,p,hit,d,0,d,2))
 for t,n in [(0,0),(0,2),(1,0),(2,2),(M,2)]:
  for hit in (0,1):
   for q in (0,1,CAP-1,CAP,CAP+1,M):
    for p in (0,1,2,M):rows.append((q,t,p,hit,0,255,0,n))
 # Token zero accepts a present entry without any metadata, including cap equality.
 for q in (0,1,2,10,M):
  for p in (0,1,CAP-1,CAP,CAP+1,M):rows.append((q,0,p,1,0,0,0,0))
 for count in (0,1,2,12,48,200):
  for t in (0,1,2,11,47,199,200):
   for hit in (0,1):
    for q in (0,1,CAP,M): rows.append((q,t,17,hit,6,2,8,201,count))
 return rows

def main():
 target=Elf(ROOT/'artifacts/node/115/hl-node');assert sha(target.blob)==SHA
 fdes={(f['initial_location'],f['initial_location']+f['address_range']) for f in target.e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 for bounds in TARGETS.values():assert bounds in fdes,bounds
 target_roles={a:k for k,(a,b) in TARGETS.items()};target_roles.update({0x1680c10:'unwrap',0x1681e40:'subtract_overflow'})
 records=json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
 for key,digest in records['source_inputs'].items():
  if key.startswith('meta.rs::'):
   name=key.split('::')[1];text=(ROOT/'src/node115-assets/src/meta.rs').read_text(encoding="utf-8")
   start=text.index('    pub fn '+name+'(');i=text.index('{',start)+1;depth=1
   while depth:
    depth+=(text[i]=='{')-(text[i]=='}');i+=1
   data=text[start:i].encode()
  else:data=(ROOT/key).read_bytes()
  assert sha(data)==digest,key
 for name,bounds in TARGETS.items():assert sha(code(target,bounds)[0])==records['bodies'][name]['sha256']
 assert target.reloc[0x64e7168]==TARGETS['fallback'][0]
 print('target',SHA);print('rustc',sp.check_output(['rustc','--version'],text=True).strip());print('capstone',cs.__version__)
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='clamped-token-',dir=ROOT/'work') as td:
  temp=Path(td);exe=temp/'anchor';flags=['rustc','--edition=2024','-O','-Coverflow-checks=yes','-Ccodegen-units=256','-Clto=thin']
  objects=[]
  for _ in range(2):
   sp.run(flags+[str((HERE/'anchor.rs').relative_to(ROOT)),'-o',str(exe)],cwd=ROOT,check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL);objects.append(exe.read_bytes())
  assert objects[0]==objects[1]
  compiled=Elf(exe);funcs=compiled.functions();selected={}
  for name in TARGETS:
   candidates=[v for k,v in funcs.items() if k==name or (name=='multiply' and '8multiply' in k) or (name=='search' and '16binary_search_by' in k)]
   assert len(candidates)==1,(name,candidates);selected[name]=candidates[0]
  roles={a:k for k,(a,b) in selected.items()}
  for k,(a,b) in funcs.items():
   if '13unwrap_failed' in k:roles[a]='unwrap'
   if '24panic_const_sub_overflow' in k:roles[a]='subtract_overflow'
  for name,bounds in TARGETS.items():
   ts,tr=signatures(target,bounds,target_roles);ss,sr=signatures(compiled,selected[name],roles)
   assert ts==ss,(name,[(i,a,b) for i,(a,b) in enumerate(zip(ts,ss)) if a!=b],len(ts),len(ss))
   tb=code(target,bounds)[0];sb=code(compiled,selected[name])[0]
   # No byte metric for different extents. CFG and calls are checked instruction by instruction.
   print(name,'target_length',len(tb),'compiler_length',len(sb),'instructions',len(ts),'semantic_CFG_equal',True)
   print(name,'target_references',json.dumps(tr));print(name,'compiler_body_sha256',sha(sb))
   if len(tb)==len(sb):print(name,'raw_equal',sum(a==b for a,b in zip(tb,sb)),'denominator',len(tb))
   print(name,'target_CFG',json.dumps([[hex(i.address),hex(i.operands[0].imm)] for i in code(target,bounds)[1] if i.group(cs.CS_GRP_JUMP)]))
   for i in range(len(ts)):
    bad=ss.copy();bad[i]=('corrupt',);rejected(lambda:check_equal(ts,bad))
  print('corruption_controls every instruction signature; extent and call-role controls')
  rejected(lambda:check_equal(TARGETS['clamped'],(0x3c49221,0x3c49351)))
  bad=dict(roles);bad[selected['multiply'][0]]='fallback';rejected(lambda:check_equal(signatures(target,TARGETS['clamped'],target_roles)[0],signatures(compiled,selected['clamped'],bad)[0]))
  # Mutate original instruction bytes, bypassing the outer target digest.
  for name,offset in [('clamped',0x10d),('clamped',0x118),('clamped',0x107),('multiply',0x25),('fallback',0x29)]:
   altered=Elf(ROOT/'artifacts/node/115/hl-node')
   va=TARGETS[name][0]+offset
   sec=altered.e.get_section_by_name('.text');pos=sec['sh_offset']+va-sec['sh_addr']
   blob=bytearray(altered.blob);blob[pos]^=1;altered.blob=bytes(blob)
   rejected(lambda:check_equal(signatures(altered,TARGETS[name],target_roles)[0],signatures(target,TARGETS[name],target_roles)[0]))
  print('raw_controls rejected changed cap, bound condition, call target, token field and decimal field')
  sp.run(['cargo','build','--offline','--locked','-j','2','--manifest-path','src/node115-assets/Cargo.toml','--target-dir',str(temp/'cargo')],cwd=ROOT,check=True,stdout=sp.DEVNULL)
  sp.run(['rustc','--edition=2024','-O','-Coverflow-checks=yes',str((HERE/'driver.rs').relative_to(ROOT)),'--extern',f'node115_assets={temp}/cargo/debug/libnode115_assets.rlib','-L',f'dependency={temp}/cargo/debug/deps','-o',str(temp/'driver')],cwd=ROOT,check=True,stderr=sp.DEVNULL)
  rows=corpus();payload=''.join(' '.join(map(str,r))+'\n' for r in rows);expect=[oracle(r) for r in rows]
  actual=sp.check_output([str(temp/'driver')],input=payload,text=True).splitlines();assert actual==expect,next(((r,a,b) for r,a,b in zip(rows,actual,expect) if a!=b),None)
  mutants={m:sum(oracle(r,m)!=o for r,o in zip(rows,expect)) for m in ('wide','inclusive','zero_is_absent')};assert all(mutants.values())
  print('cases',len(rows),'four_implementations_each','input_sha256',sha(payload.encode()),'output_sha256',sha(('\n'.join(expect)+'\n').encode()));print('semantic_mutants',json.dumps(mutants,sort_keys=True))
 print('PASS')
def check_equal(a,b):assert a==b
if __name__=='__main__':main()
