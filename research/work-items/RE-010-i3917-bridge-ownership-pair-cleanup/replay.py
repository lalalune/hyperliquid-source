#!/usr/bin/env python3
"""MIT. Static bridge cleanup proof and independent, source-only Rust tests."""
import hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x301db20
ENDS={0x1895890:0x1895903,BASE:0x301dbef,0x4869ef0:0x4869f63}
RINGS={0x1895890:0x24f9fc0,BASE:0x458c6e0,0x4869ef0:0x585b2c0}
TREES={0x1895890:0x247ca00,BASE:0x393a200,0x4869ef0:0x5250060}
def need(x,msg):
 if not x: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
# Full middle-body instructions, including exceptional exit, are independently
# fixed here; address operands are explicit original ELF VAs.
EXPECTED='''push r15
push r14
push rbx
sub rsp, 0x50
mov rbx, rdi
mov r15, qword ptr [rdi + 0x68]
mov rax, r15
neg rax
jno 0x301db79
mov rcx, qword ptr [rbx + 0x70]
test rcx, rcx
je 0x301dba4
mov rdx, qword ptr [rbx + 0x78]
mov rax, qword ptr [rbx + 0x80]
mov qword ptr [rsp + 0x10], 0
mov qword ptr [rsp + 0x18], rcx
mov qword ptr [rsp + 0x20], rdx
mov qword ptr [rsp + 0x30], 0
mov qword ptr [rsp + 0x38], rcx
mov qword ptr [rsp + 0x40], rdx
mov ecx, 1
jmp 0x301dba8
lea rdi, [rbx + 0x68]
call 0x458c6e0
test r15, r15
je 0x301dbc1
mov rdi, qword ptr [rbx + 0x70]
shl r15, 5
lea rsi, [r15 + r15*2]
xor edx, edx
add rsp, 0x50
pop rbx
pop r14
pop r15
jmp qword ptr [rip + 0x34c18fc]
xor ecx, ecx
xor eax, eax
mov qword ptr [rsp + 8], rcx
mov qword ptr [rsp + 0x28], rcx
mov qword ptr [rsp + 0x48], rax
lea rdi, [rsp + 8]
call 0x393a200
add rsp, 0x50
pop rbx
pop r14
pop r15
ret
mov r14, rax
test r15, r15
je 0x301dbe7
mov rdi, qword ptr [rbx + 0x70]
shl r15, 5
lea rsi, [r15 + r15*2]
xor edx, edx
call qword ptr [rip + 0x34c18b9]
mov rdi, r14
call 0x63f0a50'''.splitlines()
def decode(md,b,a):
 ii=list(md.disasm(b,a));need(sum(i.size for i in ii)==len(b),'complete decode');return ii
def middle(md,b):
 ii=decode(md,b,BASE)
 need([(i.mnemonic+' '+i.op_str).strip() for i in ii]==EXPECTED,'middle instruction contract')
 return ii
def source_object(path):
 with path.open('rb') as f:
  e=ELFFile(f);st=e.get_section_by_name('.symtab');sym=next(x for x in st.iter_symbols() if x.name=='pair_cleanup');sec=e.get_section(sym['st_shndx']);b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']];rr=[]
  for rs in e.iter_sections():
   if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
    syms=e.get_section(rs['sh_link'])
    for r in rs.iter_relocations():
     s=syms.get_symbol(r['r_info_sym']);name=s.name
     if not name and isinstance(s['st_shndx'],int):name=e.get_section(s['st_shndx']).name
     rr.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
  return dict(length=len(b),sha256=digest(b),hex=b.hex(),relocations=rr)
def main():
 for name,sha in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():need(digest((ROOT/name).read_bytes())==sha,'input '+name)
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(digest(data)==SHA,'target digest')
 ss=elf_index.sections(data);_,fs=fde_extents.eh_frame_records(data,ss);fs={f['start']:f for f in fs}
 def read(a,n):
  rows=[s for s in ss if s['type']!=8 and s['flags']&2 and s['address']<=a and a+n<=s['address']+s['size']]
  need(len(rows)==1,'file backed allocated extent');s=rows[0];o=s['offset']+a-s['address'];return data[o:o+n]
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 records=[]
 for a,end in ENDS.items():
  need(a in fs and fs[a]['end']==end,'exact FDE boundary');ii=decode(md,read(a,end-a),a);by={i.address:i for i in ii};edges=[];calls=[];slots=[]
  for i in ii:
   if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
    dest=i.operands[0].imm
    need(dest in by or dest in fs,'branch target');edges.append([hex(i.address),hex(dest)])
   if i.mnemonic in ('call','jmp'):
    op=i.operands[0]
    if op.type==X86_OP_IMM and op.imm not in by:calls.append([hex(i.address),hex(op.imm)])
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:slots.append([hex(i.address),hex(i.address+i.size+op.mem.disp)])
  need([x[1] for x in slots]==['0x64df4a0']*2,'normal and exceptional sized-free slot')
  need(any(int(x[1],16)==RINGS[a] for x in calls),'ring dependency')
  need(any(int(x[1],16)==TREES[a] for x in calls),'tree dependency')
  records.append(dict(start=hex(a),end=hex(end),fde=hex(fs[a]['fde']),lsda=hex(fs[a]['lsda']),sha256=digest(read(a,end-a)),instructions=len(ii),edges=edges,calls=calls,slots=slots))
 raw=read(BASE,207);ii=middle(md,raw)
 # These mutations run after artifact authentication, testing the local contract.
 for off in range(len(raw)):
  bad=bytearray(raw);bad[off]^=1
  try:middle(md,bad)
  except ValueError:pass
  else:raise ValueError(f'byte mutation escaped {off}')
 for off in [0x5e,0x9d]:
  bad=bytearray(raw);bad[off:off+4]=(0x24f9fc0-(BASE+off+4)).to_bytes(4,'little',signed=True)
  try:middle(md,bad)
  except ValueError:pass
  else:raise ValueError('valid but wrong dependency escaped')
 for a in ENDS:need(a+1 not in fs,'nonentry boundary control')
 # Parent edge provides bridge ownership, not a new discovery of the parent body.
 call=decode(md,read(0x30e6d0e,5),0x30e6d0e)
 need(len(call)==1 and call[0].mnemonic=='call' and call[0].operands[0].imm==BASE,'excess pair cleanup owner')
 elf=ELFFile(io.BytesIO(data));rels=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0]
 need(len(rels)==1 and rels[0]['r_info_type']==8 and rels[0]['r_info_sym']==0 and rels[0]['r_addend']==0x635de30,'sized-free dynamic relocation')
 deps=[]
 for a in sorted(set(RINGS.values())|set(TREES.values())):
  need(a in fs,'dependency FDE');f=fs[a];b=read(a,f['end']-a);decode(md,b,a)
  deps.append(dict(start=hex(a),end=hex(f['end']),sha256=digest(b),fde=hex(f['fde'])))
 scratch=ROOT/'work/worker31';scratch.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='pair-cleanup-',dir=scratch) as d:
  d=Path(d);builds=[]
  for n in range(2):
   out=d/f'probe{n}.o'
   subprocess.run(['rustc','--crate-name','probe','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1',str(P/'probe.rs'),'-o',str(out)],check=True)
   builds.append(source_object(out))
  need(builds[0]==builds[1],'two fresh source body/relocation builds')
  need(builds[0]['length']==233,'retained source extent')
  subprocess.run(['rustc','--edition=2021','--test','-C','opt-level=2',str(P/'probe.rs'),'-o',str(d/'tests')],check=True)
  subprocess.run([str(d/'tests'),'--test-threads=1'],check=True)
 result=dict(target_sha256=SHA,functions=records,dependencies=deps,allocator_slot=dict(address='0x64df4a0',type='R_X86_64_RELATIVE',addend='0x635de30'),source=builds[0],comparison=dict(mode='extent-mismatch',target_bytes=207,source_bytes=233,aligned_bytes_claimed=0),controls=dict(instruction_byte_mutations=207,wrong_valid_callees=2,nonentry=3),tools=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),capstone=capstone.__version__))
 selected='address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{(i.mnemonic+' '+i.op_str).strip()}\n' for i in ii)
 if '--record' in sys.argv:
  (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'selected.tsv').write_text(selected, encoding="utf-8")
 else:
  need(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'retained observations');need(selected==(P/'selected.tsv').read_text(encoding="utf-8"),'retained instructions')
 print('PASS: 3 cleanup FDEs; 6 dependency FDEs; 57 middle instructions; 207 byte mutations; 2 wrong-callee controls; 3 nonentries; 2 source builds; 2 Rust tests.')
 print('RETAINED MISMATCH: Rust 233 bytes versus target 207; no aligned-byte or identity credit.')
if __name__=='__main__':main()
