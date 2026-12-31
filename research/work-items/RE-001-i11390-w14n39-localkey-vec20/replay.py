#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No arguments. Static ELF validation and source-built synthetic tests only."""
import hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x4e37090
N=221
def sha(b):return hashlib.sha256(b).hexdigest()
def need(x,msg):
 if not x:raise ValueError(msg)
def reject(f):
 try:f()
 except ValueError:return
 raise AssertionError('negative control accepted')
def run(args):
 out=subprocess.check_output(args,text=True,stderr=subprocess.STDOUT)
 print(out,end='', flush=True);return out
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
need(sha(raw)==SHA,'artifact digest')
e=ELFFile(io.BytesIO(raw))
def at(a,n):
 off=next(e.address_offsets(a,n));return raw[off:off+n]
rr={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
fdes={x['initial_location']:x for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
expected=json.loads((P/'focused.json').read_text())
for r in expected['functions']:
 a=r['address'];f=fdes[a];n=f['address_range']
 need(n==r['length'] and sha(at(a,n))==r['sha256'],'function body/FDE identity')
 need(f.offset==r['fde_offset'] and f.cie.offset==r['cie_offset'],'FDE/CIE identity')
 need(sha(at(e.get_section_by_name('.eh_frame')['sh_addr']+f.offset,f['length']+4))==r['fde_sha256'],'raw FDE')
 print('FUNCTION',json.dumps(r,sort_keys=True), flush=True)
body=at(A,N)
need(body.hex()==expected['body_hex'],'target body')
ins=list(md.disasm(body,A));need(sum(x.size for x in ins)==N,'complete decode')
for x in ins:print(f'{x.address:x}: {x.bytes.hex():24} {x.mnemonic} {x.op_str}'.rstrip(), flush=True)
def calls(b,rel):
 result={}
 for x in md.disasm(b,A):
  if x.mnemonic=='call':
   result[str(x.address-A)]=x.operands[0].imm if x.bytes[0]==0xe8 else rel[x.address+x.size+x.disp]
 return result
need(calls(body,rr)==expected['calls'],'callee resolution')
for off,dest in calls(body,rr).items(): print('CALL',off,hex(dest), flush=True)
loc=0x64bd6e0
n,line,col=struct.unpack('<QII',at(loc+8,16));path=at(rr[loc],n).decode()
need([path,line,col]==expected['panic_location'],'panic location')
print('PANIC',path,line,col, flush=True)
# Validate the PLT identity using its decoded GOT slot and dynamic relocation.
plt=next(md.disasm(at(0x63f0a50,6),0x63f0a50));slot=plt.address+plt.size+plt.disp
rela=e.get_section_by_name('.rela.plt');sym=e.get_section(rela['sh_link'])
need(any(r['r_offset']==slot and sym.get_symbol(r['r_info_sym']).name=='_Unwind_Resume' for r in rela.iter_relocations()),'resume identity')
def check_body(b):need(len(b)==N and sha(b)==sha(body),'body corruption')
for i in range(N):
 for bit in range(8):
  b=bytearray(body);b[i]^=1<<bit;reject(lambda:check_body(b))
reject(lambda:check_body(body[:-1]));reject(lambda:check_body(body+b'\x90'))
for x in ins:
 if x.mnemonic!='call':continue
 b=bytearray(body);rel=dict(rr)
 if x.bytes[0]==0xe8:b[x.address-A+1]^=1
 else:rel[x.address+x.size+x.disp]^=1
 reject(lambda:need(calls(b,rel)==expected['calls'],'call mutation'))
print('CONTROLS: all body bit flips, truncation, extension and every call edge rejected', flush=True)
# A focused recorded coverage snapshot is evidence of the selection only, not a live credit claim.
need(expected['coverage_selection']['overlaps']==[],'selection was uncovered')
print('TOOLS',capstone.__version__,elftools.__version__, flush=True)
run(['rustc','+1.95.0','-vV']);run(['objdump','--version'])
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
 t=Path(td);src=t/'model.rs';src.write_text((P/'model.rs').read_text())
 objects=[]
 for i in range(2):
  o=t/f'model{i}.o';run(['rustc','+1.95.0','-O','--crate-type=lib','--emit=obj','--remap-path-prefix',str(t)+'=/packet',str(src),'-o',str(o)]);objects.append(o.read_bytes())
 need(objects[0]==objects[1],'two-build reproducibility')
 ce=ELFFile(io.BytesIO(objects[0]));s=next(s for s in ce.get_section_by_name('.symtab').iter_symbols() if s.name=='candidate')
 cb=ce.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
 print('COMPARISON',json.dumps({'target_bytes':N,'candidate_bytes':len(cb),'target_sha256':sha(body),'candidate_sha256':sha(cb),'raw_equal':body==cb,'normalization':[],'candidate_hex':cb.hex(),'positional_difference_offsets':[i for i,(a,b) in enumerate(zip(body,cb)) if a!=b]},sort_keys=True), flush=True)
 run(['objdump','-dr','--disassemble=candidate',str(t/'model0.o')])
 def test(source,name):
  src.write_text(source);exe=t/name
  run(['rustc','+1.95.0','-O','--test',str(src),'-o',str(exe)])
  p=subprocess.run([str(exe),'--test-threads=1'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  print(name, flush=True);print(p.stdout, flush=True);return p.returncode
 source=(P/'model.rs').read_text();need(test(source,'positive')==0,'Rust tests')
 mutants={
 'leaked_clone':source.replace('unsafe { reorder(slice, &mut handle); }','unsafe { reorder(slice, &mut handle); }\n        std::mem::forget(handle);'),
 'skip_helper':source.replace('unsafe { reorder(slice, &mut handle); }','let _ = (slice, &mut handle);'),
 'lost_allocation':source.replace('    items\n}', '    items.clone()\n}'),
 }
 for name,source in mutants.items():need(test(source,name)!=0,'source mutation accepted')
 print('PASS: static bindings; two identical objects; five positive tests; three rejected Rust mutants', flush=True)
