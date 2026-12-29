#!/usr/bin/env python3
"""Build independent Rust only; authenticate and statically inspect #115."""
import hashlib, io, json, os, resource, shutil, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE=Path(__file__).resolve().parent
ROOT=Path.cwd()
sys.path.insert(0,str(HERE))
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.run(args,check=True,capture_output=True,text=True,**kw)
# Focused source inputs are content pinned; no whole catalogue or crate hash.
inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
for path,digest in inputs['source_inputs'].items():assert sha((ROOT/path).read_bytes())==digest,path
import oracle as o
assert sha(o.image.data)==inputs['artifact_sha256']
assert o.fde['start']==o.START and o.fde['end']==o.END
for x in o.ops.values():
    if x.group(o.capstone.CS_GRP_JUMP) and x.operands[0].type==o.X86_OP_IMM:
        d=x.operands[0].imm
        assert d in o.ops or d in o.ROLES
for a,b,lp,action in o.sites:
    assert a in o.ops and (b in o.ops or b==o.END)
    assert not lp or lp in o.ops
work=ROOT/'work/re012-dispatch-native';work.mkdir(parents=True,exist_ok=True)
all_cases=list(o.cases())
# Include high-bit and wrapping counter/capacity boundaries without making Vecs.
for tag in [4,5]:
 for cap in [2**63-1,2**63,2**63+1,2**64-1]:
  for fault in [0,1<<(ord('S' if tag==4 else 'B')%32)]:
   all_cases.append((tag,3,5,0,1,cap,fault))
expected=[o.interpret(c) for c in all_cases]
normal=[(c,e) for c,e in zip(all_cases,expected) if not e.endswith(' 999')]
# A representative for each distinct double-unwind trace; never execute target.
double={}
for c,e in zip(all_cases,expected):
 if e.endswith(' 999'):double.setdefault(e.split()[0],c)
inputs_text=''.join(' '.join(map(str,c))+'\n' for c,e in normal)
expected_lines=[e for c,e in normal]
checks=[]
for opt in ['0','3']:
 exe=work/('probe'+opt)
 run(['rustc','--edition=2021','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(exe)])
 out=run([str(exe)],input=inputs_text).stdout.splitlines()
 assert len(out)==len(expected_lines)
 for i,(a,b) in enumerate(zip(out,expected_lines)):assert a==b,(normal[i][0],a,b)
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 for trace,c in double.items():
  r=subprocess.run([str(exe)],input=' '.join(map(str,c))+'\n',capture_output=True,text=True)
  assert r.returncode==-6,(trace,r.returncode,r.stderr)
 checks.append({'opt':opt,'cases':len(out),'trace_sha256':sha(('\n'.join(out)+'\n').encode()),'double_unwind_abort_traces':sorted(double)})
# Capture complete compiled symbol, all actual relocations and exception bytes.
def compile_object(directory, source=None):
 directory.mkdir(parents=True,exist_ok=True)
 (directory/'native.rs').write_text(source if source is not None else (HERE/'native.rs').read_text(encoding="utf-8"), encoding="utf-8")
 obj=directory/'native.o'
 run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind','-C','relocation-model=pic','--crate-name=dispatch_native',str(directory/'native.rs'),'-o',str(obj)])
 e=ELFFile(io.BytesIO(obj.read_bytes()));sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='cancel_native')
 idx=sym['st_shndx'];sec=e.get_section(idx);start=sym['st_value'];size=sym['st_size'];body=sec.data()[start:start+size]
 rel=[]
 for rs in e.iter_sections():
  if isinstance(rs,RelocationSection) and rs['sh_info']==idx:
   st=e.get_section(rs['sh_link'])
   for r in rs.iter_relocations():
    s=st.get_symbol(r['r_info_sym']);name=s.name
    if not name and isinstance(s['st_shndx'],int):name=e.get_section(s['st_shndx']).name
    rel.append({'offset':r['r_offset']-start,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':name})
 exc={s.name:s.data().hex() for s in e.iter_sections() if s.name.startswith('.gcc_except_table')}
 return {'length':size,'body_hex':body.hex(),'body_sha256':sha(body),'relocations':rel,'exception_tables':exc},obj
candidate,obj=compile_object(work/'build-a')
second,_=compile_object(work/'other-absolute-build-b')
assert candidate==second
bindings={'connect':0x2caaf60,'send':0x2ca5820,'header':0x2c92940,'body':0x2c91ef0,'stream':0x2c9d280,'timer':0x2ca0790,'driver_a':o.image.relative[0x64dfdb8],'driver_d':o.image.relative[0x64dfdc8],'release':o.image.relative[0x64df4a0],'_Unwind_Resume':0x63f0a50}
for name in bindings:assert any(r['symbol']==name for r in candidate['relocations']),name
from compiled import compare
compiled_checks=compare(o,obj,bindings,all_cases,expected)
# A real native double-unwind regression; normal traces alone cannot reject it.
wrong=(HERE/'native.rs').read_text(encoding="utf-8").replace('stream(self.0.add(0xd8));\n            self.0.add(0x17c).write(0);','let _clear = Clear(self.0.add(0x17c));\n            stream(self.0.add(0xd8));')
assert wrong!=(HERE/'native.rs').read_text(encoding="utf-8")
wrong_candidate,wrong_obj=compile_object(work/'rejected-double-clear',wrong)
try:
    compare(o,wrong_obj,bindings,all_cases,expected)
except AssertionError as error:
    double_clear_control={'witness':str(error),'body_sha256':wrong_candidate['body_sha256'],'length':wrong_candidate['length']}
    assert '999' in str(error),error
else:raise AssertionError('double-unwind store regression not detected')
# Actual target direct and relocated calls/tail jumps, without normalization.
transfers=[]
for x in o.ops.values():
 if x.mnemonic not in ('call','jmp'):continue
 a=x.operands[0];dest=None;slot=None
 if a.type==o.X86_OP_IMM:dest=a.imm
 elif a.type==o.X86_OP_MEM and a.mem.base==o.capstone.x86.X86_REG_RIP:
  slot=x.address+x.size+a.mem.disp;dest=o.image.relative[slot]
 if dest in o.ROLES:transfers.append({'site':hex(x.address),'role':o.ROLES[dest],'destination':hex(dest),'slot':hex(slot) if slot else None})
# Semantic target controls; these are distinct from full digest rejection.
mutations=[]
for addr in [0x2ca409e,0x2ca40d0,0x2ca40e4,0x2ca40ed,0x2ca4107,0x2ca4114,0x2ca414d,0x2ca41b9,0x2ca41a6]:
 b=bytearray(o.ops[addr].bytes);b[-1]^=1
 ins=list(o.cs.disasm(b,addr));assert len(ins)==1
 witness=next((c for c,e in zip(all_cases,expected) if o.interpret(c,{**o.ops,addr:ins[0]})!=e),None)
 assert witness is not None
 mutations.append({'site':hex(addr),'witness':witness})
# Native source controls must independently fail against the same target oracle.
source=(HERE/'native.rs').read_text(encoding="utf-8")
source_mutations=[('outer','3 => connect','2 => connect'),('buffer','capacity != 0','capacity == 0'),('clear','0x17c','0x17d'),('body','5 => {','7 => {'),('reference','== 1 {','== 2 {'),('order','let _clear = Clear(p.add(0x201));\n                        let _buffer = Buffer(p, 0x218);','let _buffer = Buffer(p, 0x218);')]
rejected=[]
for name,old,new in source_mutations:
 assert old in source,(name,old)
 d=work/('mutant-'+name);d.mkdir(exist_ok=True)
 (d/'native.rs').write_text(source.replace(old,new,1), encoding="utf-8");shutil.copyfile(HERE/'probe.rs',d/'probe.rs')
 run(['rustc','--edition=2021','-C','opt-level=3',str(d/'probe.rs'),'-o',str(d/'probe')])
 r=subprocess.run([str(d/'probe')],input=inputs_text,capture_output=True,text=True)
 assert r.returncode!=0 or r.stdout.splitlines()!=expected_lines,name
 rejected.append(name)
record={'target_sha256':sha(o.image.data),'source_base':inputs['source_base'],'fde':o.fde,'target_body_sha256':sha(o.raw),'target_body_hex':o.raw.hex(),'lsda':o.sites,'jump_table':o.image.table(0x60b9c0,4),'caller':{'site':'0x2c870bb','bytes':o.image.read(0x2c870bb,5).hex()},'transfers':transfers,'bindings':{k:hex(v) for k,v in bindings.items()},'candidate':candidate,'compiled_checks':compiled_checks,'double_clear_control':double_clear_control,'comparison':{'mode':'extent-mismatch' if len(o.raw)!=candidate['length'] else 'unmatched','target_length':len(o.raw),'source_length':candidate['length'],'normalization_masks':[],'identity_credit':0},'checks':checks,'target_mutations':mutations,'source_mutations_rejected':rejected,'coverage':{'instructions':len(o.coverage),'total':len(o.ops),'conditional_edges':len(o.edges)},'tools':{'rustc':run(['rustc','-Vv']).stdout,'capstone':o.capstone.__version__}}
assert len(o.coverage)==len(o.ops)
text=json.dumps(record,indent=2)+'\n'
raw='TARGET\n'+'\n'.join(f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in o.ops.values())+'\nCANDIDATE (section-relative)\n'
raw+='\n'.join(f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in o.cs.disasm(bytes.fromhex(candidate['body_hex']),0))+'\n'
if '--record' in sys.argv:
 (HERE/'results.json').write_text(text, encoding="utf-8");(HERE/'raw.txt').write_text(raw, encoding="utf-8")
else:
 assert text==(HERE/'results.json').read_text(encoding="utf-8"),'results differ'
 assert raw==(HERE/'raw.txt').read_text(encoding="utf-8"),'disassembly differs'
print(json.dumps({'comparison':record['comparison'],'checks':checks,'compiled_checks':{'cases':compiled_checks['cases'],'coverage':compiled_checks['coverage'],'lsda_controls':len(compiled_checks['lsda_controls'])},'source_controls':rejected,'target_controls':len(mutations),'coverage':record['coverage']}))
