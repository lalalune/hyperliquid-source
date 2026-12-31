# SPDX-License-Identifier: MIT
"""Offline, no-argument replay. Never executes the captured ELF."""
import io,json,os,struct,subprocess,sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from elf import Elf,check,sha
P=Path(__file__).resolve().parent
S=P/'.scratch';S.mkdir(exist_ok=True)
T=json.loads((P/'target.json').read_text())
MD=Cs(CS_ARCH_X86,CS_MODE_64);MD.detail=True

def run(args):
 r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,check=True)
 print(r.stdout,end='', flush=True);return r.stdout

def reject(name,fn):
 try:fn()
 except (ValueError,AssertionError): print('REJECT',name, flush=True);return
 raise AssertionError('control unexpectedly accepted: '+name)

def branch(body,base):
 ins=list(MD.disasm(body,base))
 check(sum(i.size for i in ins)==len(body),'truncated instruction')
 check(len(ins)==2 and ins[0].mnemonic=='mov' and ins[0].op_str=='rdi, qword ptr [rdi]' and ins[1].mnemonic=='jmp','reference ABI mismatch')
 return ins[-1].operands[0].imm

def obj_symbol(elf,name):
 sy=elf.get_section_by_name('.symtab');sym=sy.get_symbol_by_name(name)[0]
 sec=elf.get_section(sym['st_shndx']);b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rr=[]
 for rsec in elf.iter_sections():
  if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==sym['st_shndx']:
   for r in rsec.iter_relocations():
    if sym['st_value']<=r['r_offset']<sym['st_value']+sym['st_size']:
     dest=sy.get_symbol(r['r_info_sym']);ds=elf.get_section(dest['st_shndx']) if isinstance(dest['st_shndx'],int) else None
     rr.append((r['r_offset']-sym['st_value'],r['r_info_type'],r['r_addend'],dest,ds))
 return b,rr

def array_accesses(code):
 # Count complete DebugList::entry indirect call sites and the final byte offset.
 ins=list(MD.disasm(code,0));check(sum(i.size for i in ins)==len(code),'helper decoding incomplete')
 calls=[i for i in ins if i.mnemonic=='call' and i.op_str=='r13']
 increments=[i.operands[1].imm for i in ins if i.mnemonic=='add' and i.op_str.split(',')[0] in ['rbx','r14'] and i.operands[1].type==2]
 return len(calls),increments

def main():
 run(['rustc','+1.95.0','--version','--verbose'])
 run(['objdump','--version'])
 print('Python',sys.version.split()[0], flush=True)
 E=Elf(os.environ.get('NODE115_ELF','artifacts/node/115/hl-node'),T['target_sha256'])
 print('target',T['target_sha256'], flush=True)
 bodies={}
 for f in T['functions']:
  a=f['start'];n=f['length'];body=E.read(a,n);fde,pos,raw=E.fde(a)
  check(fde['initial_location']==a and fde['address_range']==n,'FDE extent')
  check(pos==f['fde_offset'] and raw.hex()==f['fde_bytes'],'FDE record')
  check(body.hex()==f['body'],'body corruption');bodies[a]=body
  print('FDE',hex(a),n,sha(body), flush=True)
 for r in json.loads((P/'focused-inputs.json').read_text())['records']:
  check(sha(E.read(r['start'],r['end']-r['start']))==r['target_body_sha256'],'focused input mismatch')
 rels={r['r_offset']:r['r_addend'] for r in E.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 for row in T['vtables']:
  a=row['address'];actual=[rels.get(a+i,struct.unpack('<Q',E.read(a+i,8))[0]) for i in range(0,32,8)]
  check(actual==row['words'],'vtable mismatch');print('vtable',hex(a),actual, flush=True)
 check(T['vtables'][0]['words']==[0,8,8,0x17a46a0],'reference vtable layout')
 check(T['vtables'][1]['words']==[0,8,8,0x17a4570],'byte reference formatter')
 for r in T['strings']:
  check(E.read(r['address'],len(r['value'])).decode()==r['value'],'literal mismatch')
 # Decode actual caller edges: the payload address is self+1, and its reference
 # is passed to DebugStruct::field with the selected callback vtable.
 caller=bodies[0x17a6930]
 def rip_at(addr,prefix):
  b=E.read(addr,len(prefix)+4);check(b[:len(prefix)]==prefix,'RIP opcode');return addr+len(b)+struct.unpack('<i',b[-4:])[0]
 check(rip_at(0x17a6994,bytes.fromhex('488d35'))==0x49ae4f,'payload label')
 check(rip_at(0x17a699b,bytes.fromhex('4c8d05'))==0x641b588,'payload vtable edge')
 check(E.read(0x17a693f,9).hex()=='488d47014889442418','payload self+1/reference materialization')
 check(E.read(0x17a69a2,5).hex()=='488d4c2418','payload reference passed as field data')
 target=bodies[0x17a46a0];check(branch(target,0x17a46a0)==0x17aad90,'tail destination')
 print('callback complete raw',target.hex(), flush=True)
 for ins in MD.disasm(target,0x17a46a0):print(hex(ins.address),ins.mnemonic,ins.op_str, flush=True)
 check(array_accesses(bodies[0x17aad90])==(8,[7]),'target eight element helper')
 print('target helper: eight entry calls, final byte offset 7', flush=True)
 flags=['--edition=2021','-C','opt-level=3','-C','codegen-units=1']
 run(['rustc','+1.95.0',*flags,'--crate-type=lib','--emit=obj',str(P/'probe.rs'),'-o',str(S/'probe.o')])
 ob=ELFFile(io.BytesIO((S/'probe.o').read_bytes()))
 positive,rs=obj_symbol(ob,'payload');check(len(rs)==1,'one tail relocation')
 off,typ,add,ds,dsec=rs[0]
 check((off,typ,add)==(4,4,-4),'PLT32 relocation metadata')
 check('array8' in dsec.name,'named eight-byte helper')
 helper=dsec.data();check(array_accesses(helper)==(8,[7]),'compiled eight element helper')
 placed=bytearray(positive);struct.pack_into('<i',placed,off,0x17aad90+add-(0x17a46a0+off))
 check(bytes(placed)==target,'complete placed callback differs')
 print('PASS complete callback with resolved PLT32; no masks:',bytes(placed).hex(), flush=True)
 print('compiled helper raw',helper.hex(), flush=True)
 print('helper raw mismatch retained',len(helper),len(bodies[0x17aad90]),sha(helper),sha(bodies[0x17aad90]), flush=True)
 for name in ['extra_reference','no_reference','slice_payload','longer_payload']:
  b,rr=obj_symbol(ob,name);print('compiled alternative',name,len(b),b.hex(), flush=True)
  if name!='longer_payload':reject(name,lambda b=b:branch(b,0))
  else:
   check(b==positive,'same-instruction negative control must remain equal')
   hh=rr[0][4].data();print('longer helper raw',hh.hex(), flush=True);print('longer helper',len(hh),sha(hh),'accesses',array_accesses(hh), flush=True)
   reject('same-code 16-byte helper',lambda:check(array_accesses(hh)==(8,[7]),'wrong payload width'))
 # Corruption controls never execute malformed target data.
 reject('wrong dereference register',lambda:branch(bytes([0x48,0x8b,0x3e])+target[3:],0x17a46a0))
 reject('truncated callback',lambda:branch(target[:-1],0x17a46a0))
 bad=bytearray(target);bad[4]^=1
 reject('tail displacement bit flip',lambda:check(branch(bad,0x17a46a0)==0x17aad90,'wrong tail'))
 reject('wrong target digest',lambda:check(sha(E.raw)=='0'*64,'digest mismatch'))
 reject('wrong FDE extent',lambda:check(T['functions'][0]['length']+1==len(target),'extent mismatch'))
 altered=list(T['vtables'][0]['words']);altered[3]=0x17a4560
 reject('double-reference callback vtable',lambda:check(altered==[0,8,8,0x17a46a0],'vtable mismatch'))
 run(['rustc','+1.95.0',*flags,'--test',str(P/'probe.rs'),'-o',str(S/'tests')])
 run([str(S/'tests')])
 print('PASS new callback replay; no crate-version, whole-helper, or runtime equivalence claim', flush=True)
if __name__=='__main__':main()
