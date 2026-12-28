#!/usr/bin/env python3
"""Offline Rust rebuild and static ELF comparison. No captured-code execution."""
import copy, hashlib, io, json, os, struct, subprocess
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OUT=ROOT/'work/w36-expiry-collector'
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,SIZE=0x3d6c410,893
FLAGS=['--edition=2024','--crate-type=staticlib','--crate-name=p','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=2','-Crelocation-model=pie','-Clto=thin']
PLAN=[(132,4,'tree_step',0x37c3db0),(304,9,'_rjem_malloc',0x64df480),(548,4,'tree_step',0x37c3db0),(729,4,'do_reserve_and_handle',0x43bd910),(845,9,'handle_error',0x64df498),(881,9,'_rjem_sdallocx',0x64df4a0),(889,4,'_Unwind_Resume',0x63f0a50)]
sha=lambda b:hashlib.sha256(b).hexdigest()
def reject(f):
 try:f()
 except (AssertionError,ValueError):return True
 return False

class Image:
 def __init__(self):
  data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
  assert sha(data)==DIGEST,'target digest'
  self.elf=ELFFile(io.BytesIO(data))
  self.rela={r['r_offset']:r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 def read(self,a,n):
  for s in self.elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
  raise ValueError(hex(a))
 def fde(self,a):
  h=self.elf.get_section_by_name('.eh_frame_hdr'); b=h['sh_addr'];d=h.data()
  assert d[:4]==bytes([1,0x1b,3,0x3b])
  rows=list(struct.iter_unpack('<ii',d[12:12+8*struct.unpack_from('<I',d,8)[0]]))
  hits=[b+y for x,y in rows if b+x==a];assert len(hits)==1
  eh=self.elf.get_section_by_name('.eh_frame')
  # Decode the selected complete FDE and CIE, not just an unwind start.
  from elftools.dwarf.callframe import CallFrameInfo
  parser=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],self.elf.get_dwarf_info().structs,for_eh_frame=True)
  f=parser._parse_entry_at(hits[0]-eh['sh_addr'])
  assert isinstance(f,FDE) and f['initial_location']==a
  return f['address_range']

# Minimal GNU ar / ELF object reader, adapted from the repository's MIT batch-1
# staking verifier. It reads actual compiler symbols and relocation sections.
class Obj:
 def __init__(self,d):
  self.d=d;off=struct.unpack_from('<Q',d,0x28)[0];sz,n,ns=struct.unpack_from('<HHH',d,0x3a)
  self.h=[struct.unpack_from('<IIQQQQIIQQ',d,off+i*sz) for i in range(n)];self.sy=[]
  for h in self.h:
   if h[1]==2:
    st=self.body(self.h[h[6]])
    for name,info,other,sec,val,size in struct.iter_unpack('<IBBHQQ',self.body(h)):
     self.sy.append((st[name:st.index(b'\0',name)].decode(),info&15,sec,val,size))
 def body(self,h):return self.d[h[4]:h[4]+h[5]]
 def get(self,name):
  hits=[s for s in self.sy if s[0]==name and s[2]]
  if not hits:return None
  assert len(hits)==1
  _,kind,sec,val,size=hits[0];code=self.body(self.h[sec])[val:val+size]
  rel=[(at-val,info&0xffffffff,add,self.sy[info>>32][0]) for h in self.h if h[1]==4 and h[7]==sec for at,info,add in struct.iter_unpack('<QQq',self.body(h)) if val<=at<val+size]
  return code,sorted(rel)
def objects(data):
 assert data[:8]==b'!<arch>\n';at=8;out=[]
 while at<len(data):
  n=int(data[at+48:at+58]);d=data[at+60:at+60+n]
  if d[:4]==b'\x7fELF' and struct.unpack_from('<H',d,16)[0]==1:out.append(Obj(d))
  at+=60+n+(n&1)
 return out
def symbol(obs,name):
 hits=[x for o in obs if (x:=o.get(name)) is not None];assert len(hits)==1,(name,len(hits));return hits[0]
def build(text,folder):
 folder.mkdir(parents=True,exist_ok=True);(folder/'probe.rs').write_text(text, encoding="utf-8")
 subprocess.run(['rustc',*FLAGS,'probe.rs','-o','libp.a'],cwd=folder,check=True,capture_output=True)
 return objects((folder/'libp.a').read_bytes())
def decode(body,start):
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
 ins=list(md.disasm(body,start));assert sum(i.size for i in ins)==len(body)
 starts={i.address for i in ins};edges=[]
 for i in ins:
  if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
   dest=int(i.op_str,16);assert dest in starts;edges.append([hex(i.address),hex(dest)])
 return ins,edges

def check(code,rs,target):
 assert len(code)==len(target)==SIZE
 assert len(rs)==len(PLAN)
 mask=set()
 for (at,kind,add,sym),(offset,k,frag,dest) in zip(rs,PLAN):
  assert (at,kind,add)==(offset,k,-4) and frag in sym
  op=b'\xe8' if k==4 else b'\xff\x15'
  assert code[at-len(op):at]==target[at-len(op):at]==op
  assert START+at+4+struct.unpack_from('<i',target,at)[0]==dest
  mask.update(range(at,at+4))
 assert all(x==y for i,(x,y) in enumerate(zip(code,target)) if i not in mask)
 return mask

def compare(obs,node):
 wrapper,wr=symbol(obs,'expired');assert len(wr)==1 and wr[0][:3]==(60,4,-4)
 name=wr[0][3];assert 'SpecFromIterNested' in name
 code,rs=symbol(obs,name);target=node.read(START,SIZE);mask=check(code,rs,target)
 assert node.fde(START)==SIZE
 ins,edges=decode(target,START)
 bridge,br=symbol(obs,rs[0][3]);assert bridge==b'\xe9\0\0\0\0' and len(br)==1 and br[0][:3]==(1,4,-4)
 assert 'btree' in br[0][3] and '4next' in br[0][3]
 assert rs[0][3]==rs[2][3]
 helpers=[]
 for sym,start in [(br[0][3],0x37c3db0),(rs[3][3],0x43bd910)]:
  body,rels=symbol(obs,sym);size=node.fde(start);original=node.read(start,size)
  excluded={i for at,kind,add,_ in rels for i in range(at,at+4)}
  equal=len(body)==size and all(a==b for i,(a,b) in enumerate(zip(body,original)) if i not in excluded)
  helpers.append(dict(symbol=sym,start=hex(start),target_extent=size,compiled_extent=len(body),compiled_hex=body.hex(),relocations=rels,nonrelocation_equal=equal,
    target_operands=[dict(offset=at,kind=kind,destination=hex(start+at+4+struct.unpack_from('<i',original,at)[0])) for at,kind,add,_ in rels] if len(body)==size else [],status='supporting comparison only; data and downstream implementation not closed'))
 slots={hex(s):hex(node.rela[s]) for s in [0x64df480,0x64df498,0x64df4a0]}
 assert slots=={'0x64df480':'0x6355830','0x64df498':'0x141e264','0x64df4a0':'0x635de30'}
 assert node.read(0x3c3fdad,5)==bytes.fromhex('e85ec61200')
 # Decode from the actual enclosing FDE before accepting the incoming call.
 caller_size=node.fde(0x3c3f780);caller,_=decode(node.read(0x3c3f780,caller_size),0x3c3f780)
 assert any(i.address==0x3c3fdad and i.mnemonic=='call' and i.op_str=='0x3d6c410' for i in caller)
 for i in range(SIZE):
  if i in mask:continue
  bad=bytearray(code);bad[i]^=1;assert reject(lambda:check(bad,rs,target))
 for j,(at,kind,add,sym) in enumerate(rs):
  bad=bytearray(target);bad[at]^=1;assert reject(lambda:check(code,rs,bad))
  wrong=copy.deepcopy(rs);wrong[j]=(at,kind,0,sym);assert reject(lambda:check(code,wrong,target))
  wrong=copy.deepcopy(rs);wrong[j]=(at,kind,add,'wrong');assert reject(lambda:check(code,wrong,target))
 assert reject(lambda:check(code[:-1],rs,target))
 return dict(target_sha256=DIGEST,start=hex(START),end=hex(START+SIZE),extent=SIZE,target_sha256_body=sha(target),compiled_hex=code.hex(),compiled_sha256=sha(code),
  collector_symbol=name,raw_equal_bytes=sum(a==b for a,b in zip(code,target)),nonrelocation_equal_bytes=SIZE-len(mask),relocations=rs,normalization=[dict(offset=a,length=4,kind=k,destination=hex(d),symbol_fragment=s) for a,k,s,d in PLAN],
  cfg_edges=edges,instruction_count=len(ins),slots=slots,incoming_call=dict(address='0x3c3fdad',parent='0x3c3f780',parent_extent=caller_size,bytes='e85ec61200'),
  wrapper=dict(extent=len(wrapper),compiled_hex=wrapper.hex(),relocations=wr,status='synthetic export, not a target function'),
  tree_bridge=dict(compiled_hex=bridge.hex(),relocations=br,status='extra five-byte wrapper; target calls iterator directly'),helpers=helpers,
  controls=dict(nonrelocation_corruptions=865,redirected_target_operands=7,wrong_addends=7,wrong_symbols=7,truncated_body=1))

def tests(text,folder,success):
 folder.mkdir(parents=True,exist_ok=True)
 (folder/'probe.rs').write_text(text+'\n'+(HERE/'checks.rs').read_text(encoding="utf-8"), encoding="utf-8")
 subprocess.run(['rustc','--edition=2024','--test','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=2','probe.rs','-o','checks'],cwd=folder,check=True,capture_output=True)
 run=subprocess.run([str(folder/'checks'),'--nocapture'],capture_output=True,text=True)
 (folder/'test.log').write_text(run.stdout+run.stderr, encoding="utf-8")
 assert (run.returncode==0)==success,run.stdout+run.stderr
 return run.returncode

def main():
 os.environ['RUSTUP_TOOLCHAIN']='1.95.0';os.environ['CARGO_BUILD_JOBS']='2'
 OUT.mkdir(parents=True,exist_ok=True)
 version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
 node=Image();text=(HERE/'probe.rs').read_text(encoding="utf-8")
 first=compare(build(text,OUT/'build-a'),node)
 assert first==compare(build(text,OUT/'build-b-longer'),node),'path/build drift'
 assert tests(text,OUT/'tests',True)==0
 mutations=[('*epoch > value.stamp','*epoch >= value.stamp'),('Some(*signer)','Some(value.owner)'),('>{r.next()}','>{r.next_back()}')]
 for i,(old,new) in enumerate(mutations):
  assert text.count(old)==1,(old,text.count(old));bad=text.replace(old,new)
  assert tests(bad,OUT/f'mutation-{i}',False)==101
  assert reject(lambda:compare(build(bad,OUT/f'mutation-object-{i}'),node))
 first['controls']['compiled_source_mutations']=3
 first['flags']=FLAGS;first['tools']={'rustc':version,'capstone':capstone.__version__}
 first['input_hashes']={f:sha((HERE/f).read_bytes()) for f in ['probe.rs','checks.rs','inputs.json']}
 output=json.dumps(first,indent=2)+'\n';(OUT/'results.json').write_text(output, encoding="utf-8")
 saved=HERE/'results.json'
 if saved.exists():assert saved.read_text(encoding="utf-8")==output,'saved result drift'
 raw='\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in decode(node.read(START,SIZE),START)[0])+'\n'
 (OUT/'original.tsv').write_text(raw, encoding="utf-8")
 if (HERE/'original.tsv').exists():assert (HERE/'original.tsv').read_text(encoding="utf-8")==raw
 print('PASS: 893-byte complete collector; 865/865 nonrelocation bytes; seven checked bindings.')
 print('PASS: two path-distinct builds, 28000 collector + 1722 partial-iterator cases, three compiled mutations.')
 print('PASS: 865 byte corruptions, 7 operand redirects, 7 wrong addends, 7 wrong symbols, truncated body.')
 print('LIMIT: extra tree-step wrapper; helper/data/unwind and full-path identity remain open.')
if __name__=='__main__':main()
