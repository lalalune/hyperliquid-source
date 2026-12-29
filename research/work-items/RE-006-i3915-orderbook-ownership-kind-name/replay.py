#!/usr/bin/env python3
"""Static CFG/data comparison only; never executes captured target instructions."""
import hashlib,importlib.util,io,json,os,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
SUPPORT='research/work-items/RE-001-node115-registry-row-labels/verify.py'
spec=importlib.util.spec_from_file_location('support',ROOT/SUPPORT); support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x4497070; END=0x4497300; TABLE=0x7cf5b0
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(v,s):
 if not v:raise ValueError(s)
def decode(raw,base):
 d=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);d.detail=True
 rows={i.address:i for i in d.disasm(raw,base)}
 need(sum(i.size for i in rows.values())==len(raw),'complete decode')
 return rows
def rip(i):
 return [i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
def object_info(raw):
 e=ELFFile(io.BytesIO(raw));sec=e.get_section_by_name('.text.kind_name'); sym=e.get_section_by_name('.symtab')
 rel={r['r_offset']:(r['r_info_type'],sym.get_symbol(r['r_info_sym']),r['r_addend']) for r in e.get_section_by_name('.rela.text.kind_name').iter_relocations()}
 table=[]
 for r in e.get_section_by_name('.rela.rodata.kind_name').iter_relocations():
  need(r['r_info_type']==2,'table PC32');s=sym.get_symbol(r['r_info_sym']);need(e.get_section(s['st_shndx']).name=='.text.kind_name','table source section')
  table.append(r['r_addend']-r['r_offset'])
 need(len(table)==11,'11 entries')
 return e,sec.data(),rel,table

def compare(im,raw,override_table=None):
 e,code,rels,ct=object_info(raw);tr=decode(im.get(START,END-START),START);cr=decode(code,0)
 tt=list(struct.unpack('<11i',im.get(TABLE,44)));tt=[TABLE+x for x in tt]
 if override_table is not None:tt=override_table
 pairs={}; reverse={};todo=[(START,0)]; refs=[]; branches=[]
 while todo:
  a,b=todo.pop()
  if a in pairs:need(pairs[a]==b,'consistent CFG mapping');continue
  need(a in tr and b in cr,'instruction boundary');need(b not in reverse,'injective CFG mapping')
  pairs[a]=b;reverse[b]=a;t=tr[a];c=cr[b]
  need(t.mnemonic==c.mnemonic,'opcode '+hex(a))
  if t.mnemonic.startswith('j') and t.operands[0].type==X86_OP_IMM:
   need(c.operands[0].type==X86_OP_IMM,'branch kind');todo.append((t.operands[0].imm,c.operands[0].imm));branches.append([hex(a),b])
   if t.mnemonic=='jmp':continue
  elif t.mnemonic=='jmp':
   need(t.op_str==c.op_str=='rcx','table branch');todo.extend(zip(tt,ct));continue
  elif rip(t):
   need(len(rip(t))==len(rip(c))==1,'rip operand');off=b+c.disp_offset
   need(off in rels,'genuine relocation');kind,s,add=rels[off];need(add==-4,'relocation addend')
   dest=rip(t)[0];tb=bytearray(t.bytes);cb=bytearray(c.bytes)
   tb[t.disp_offset:t.disp_offset+4]=b'\0'*4;cb[c.disp_offset:c.disp_offset+4]=b'\0'*4
   need(tb==cb,'RIP instruction outside displacement')
   if t.mnemonic=='call':
    need(kind==9,'call GOTPCREL')
    if dest==0x64df480:need(s.name=='alloc_bytes','allocation role')
    else:need(dest==0x64df498 and 'raw_vec12handle_error' in s.name,'nonreturn allocation error')
    refs.append([hex(a),b,kind,s.name,hex(dest)])
    if dest==0x64df498:continue
   elif t.mnemonic=='lea':
    need(kind==2 and dest==TABLE and e.get_section(s['st_shndx']).name=='.rodata.kind_name','table reference')
   else:
    need(t.mnemonic=='movups' and kind==2,'literal load')
    data=e.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+16]
    need(im.get(dest,16)==data,'literal bytes');refs.append([hex(a),b,kind,data.hex(),hex(dest)])
  else:
   need(t.bytes==c.bytes,'instruction bytes '+hex(a))
  if t.mnemonic!='ret':todo.append((a+t.size,b+c.size))
 need(len(pairs)==len(tr)==len(cr),'full instruction coverage')
 return {'target_bytes':END-START,'source_bytes':len(code),'instructions':len(pairs),'branches':branches,'references':refs,'mapping':[[hex(a),b] for a,b in sorted(pairs.items())],'table':[[i,hex(a),b] for i,(a,b) in enumerate(zip(tt,ct))]},tr

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==PIN,'target digest');im=support.Image(data)
 _,fs=eh_frame_records(data,im.sections);f,=[f for f in fs if f['start']==START];need(f['end']==END and f['lsda'] is None,'whole FDE no local LSDA')
 compiler=subprocess.check_output(['rustc','--version'],text=True).strip();need(compiler.startswith('rustc 1.95.0 '),'compiler pin')
 with tempfile.TemporaryDirectory(prefix='kind-name-',dir=ROOT/'work') as td:
  td=Path(td);objs=[]
  for k in range(2):
   out=td/f'{k}.o';subprocess.run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(HERE/'candidate.rs'),'-o',str(out)],check=True);objs.append(out.read_bytes())
  need(objs[0]==objs[1],'two identical object builds');result,rows=compare(im,objs[0])
  # Recover each complete output from its bounded straight-line stores, statically.
  names=[]
  for tag,a,b in result['table']:
   a=int(a,16); seq=[]
   while a!=0x449727a:
    i=rows[a];seq.append(i)
    if i.mnemonic=='jmp':a=i.operands[0].imm
    else:a+=i.size
   n=seq[0].operands[1].imm;buf=bytearray(n);covered=set();reg={}
   for i in seq:
    if i.mnemonic in ('movabs','mov') and i.operands[0].type!=X86_OP_MEM and i.operands[1].type==X86_OP_IMM:
     reg[i.reg_name(i.operands[0].reg)]=i.operands[1].imm
    if i.mnemonic=='movups' and rip(i):reg['xmm0']=im.get(rip(i)[0],16)
    if i.mnemonic in ('mov','movups') and i.operands[0].type==X86_OP_MEM:
     o,v=i.operands;need(i.reg_name(o.mem.base)=='rax','output store base');p=o.mem.disp
     val=v.imm if v.type==X86_OP_IMM else reg[i.reg_name(v.reg)]
     bb=val if isinstance(val,bytes) else val.to_bytes(o.size,'little',signed=False)
     need(0<=p and p+len(bb)<=n,'bounded initialized write');buf[p:p+len(bb)]=bb;covered.update(range(p,p+len(bb)))
   need(len(covered)==n,'fully initialized output');names.append(buf.decode('ascii'))
  (td/'oracle').write_text('\n'.join(names)+'\n', encoding="utf-8")
  (td/'tests.rs').write_text((HERE/'candidate.rs').read_text(encoding="utf-8")+(HERE/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
  subprocess.run(['rustc','--edition=2021','--test','-C','opt-level=2',str(td/'tests.rs'),'-o',str(td/'tests')],check=True)
  subprocess.run([str(td/'tests'),'--test-threads=1'],env=dict(os.environ,KIND_ORACLE=str(td/'oracle')),check=True)
  # Corrupt one opcode in each compiled instruction, excluding digest guards.
  e,code,rel,ct=object_info(objs[0]);section=e.get_section_by_name('.text.kind_name')
  opcode_rejected=0
  for b in decode(code,0):
   bad=bytearray(objs[0]);bad[section['sh_offset']+b]^=1
   try:compare(im,bytes(bad))
   except (ValueError,IndexError,KeyError):opcode_rejected+=1
  need(opcode_rejected==len(rows),'all opcode mutations rejected')
  relocation_rejected=0
  rs=e.get_section_by_name('.rela.text.kind_name')
  for j in range(rs.num_relocations()):
   bad=bytearray(objs[0]);off=rs['sh_offset']+j*24+8
   info=struct.unpack_from('<Q',bad,off)[0];struct.pack_into('<Q',bad,off,(info & ~0xffffffff)|99)
   try:compare(im,bytes(bad))
   except ValueError:relocation_rejected+=1
  need(relocation_rejected==rs.num_relocations(),'all relocation-kind mutations rejected')
  rejected=0
  for tag in range(11):
   table=[int(x[1],16) for x in result['table']];table[tag]=table[(tag+1)%11]
   try:compare(im,objs[0],table)
   except ValueError:rejected+=1
  need(rejected==11,'table mutations rejected')
  # Actual compiled wrong-string mutation must fail literal/immediate comparison.
  mutant=(HERE/'candidate.rs').read_text(encoding="utf-8").replace('=>"Vault Close"','=>"Vault Cl0se"')
  need(mutant!=(HERE/'candidate.rs').read_text(encoding="utf-8"),'mutation applies');(td/'mut.rs').write_text(mutant, encoding="utf-8")
  subprocess.run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3',str(td/'mut.rs'),'-o',str(td/'mut.o')],check=True)
  try:compare(im,(td/'mut.o').read_bytes())
  except ValueError:pass
  else:raise ValueError('compiled mutation accepted')
  result.update(opcode_mutations_rejected=opcode_rejected,relocation_mutations_rejected=relocation_rejected,fde=f,target_sha256=PIN,compiler=compiler,object_sha256=sha(objs[0]),names=names,table_bytes=im.get(TABLE,44).hex(),table_mutations_rejected=rejected,compiled_mutations_rejected=1)
  # A distinct ownership edge: this buffer is published at result +0x48,
  # and is freed locally only after the constructor has returned successfully.
  caller,=[x for x in fs if x['start']==0x58eb380]
  rr=decode(im.get(caller['start'],caller['end']-caller['start']),caller['start'])
  facts={0x58eb3d1:'mov rax, qword ptr [rdx + 0x68]',0x58eb3da:'mov rax, qword ptr [rdx + 0x70]',
   0x58eb6ed:'lea rdi, [rsp + 0x20]',0x58eb6f2:'mov rsi, qword ptr [rsp + 0x58]',
   0x58eb6f7:'mov rdx, qword ptr [rsp + 0xb0]',0x58eb7a4:'movups xmm1, xmmword ptr [rsp + 0x20]',
   0x58eb7a9:'movups xmmword ptr [rbx + 0x48], xmm1',0x58eb7ad:'mov rax, qword ptr [rsp + 0x30]',
   0x58eb7b2:'mov qword ptr [rbx + 0x58], rax',0x58eb95e:'mov rsi, qword ptr [rsp + 0x20]',
   0x58eb963:'test rsi, rsi',0x58eb96b:'je 0x58eb97a',0x58eb96d:'mov rdi, qword ptr [rsp + 0x28]',
   0x58eb972:'xor edx, edx'}
  for a,asm in facts.items():need((rr[a].mnemonic+' '+rr[a].op_str).rstrip()==asm,'caller fact')
  need(rip(rr[0x58eb6ff])==[0x64e5a58] and rip(rr[0x58eb974])==[0x64df4a0],'caller slots')
  relocs=im.relocs();need(relocs[0x64e5a58][:2]==(8,START),'constructor relocation')
  _,lsda=_decode_lsda(lambda a,n:(im.off(a,n),im.get(a,n)),caller['lsda'],caller['start'])
  witnesses=[]
  for a,pad in [(0x58eb6ff,0x58eb947),(0x58eb8ed,0x58eb95b)]:
   row,=[x for x in lsda if x[0]<=a<x[0]+x[1]];need(row[2]==pad,'ownership pad')
   need(row[0]<=a+rr[a].size-1<row[0]+row[1],'whole call covered')
   witnesses.append([hex(a),list(row)])
  selected=[]
  for a,b in [(0x58eb3d1,0x58eb3e6),(0x58eb6ed,0x58eb705),(0x58eb7a4,0x58eb7b6),(0x58eb947,0x58eb984)]:
   chunk=[i for i in rr.values() if a<=i.address<b];need(chunk[0].address==a and chunk[-1].address+chunk[-1].size==b,'caller range')
   selected.extend([[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in chunk])
  result['caller']={'fde':caller,'sha256':sha(im.get(caller['start'],caller['end']-caller['start'])),'rows':selected,'lsda_witnesses':witnesses}
  result['target_relocations']={hex(a):list(relocs[a]) for a in [0x64e5a58,0x64df480,0x64df498,0x64df4a0]}
  result['disassembly']=[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in rows.values()]
  result['support_sha256']={p:sha((ROOT/p).read_bytes()) for p in [SUPPORT,'tools/fde_extents.py','tools/elf_index.py','tools/grow_family_panic_static.py']}
  result['tools']={'capstone':capstone.__version__,'python':sys.version.split()[0]}
  if '--capture' in sys.argv:(HERE/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
  else:need(result==json.loads((HERE/'records.json').read_text(encoding="utf-8")),'retained observations')
  print(json.dumps({k:result[k] for k in ['target_bytes','source_bytes','instructions','names','table_mutations_rejected','compiled_mutations_rejected','opcode_mutations_rejected','relocation_mutations_rejected']},indent=2))
if __name__=='__main__':main()
