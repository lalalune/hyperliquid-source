import json,hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs,CS_ARCH_X86,CS_MODE_64

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


p=Path('research/work-items/RE-006-i3915-orderbook-rebuild-priority-insert-body')
t=Path('artifacts/node/115/hl-node'); digest=hashlib.sha256(t.read_bytes()).hexdigest(); assert digest=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
f=t.open('rb'); e=ELFFile(f); text=e.get_section_by_name('.text'); base=text['sh_addr']; data=text.data()
a=0x4dbe910; end=0x4dbedcf
fde=[x for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE) and x['initial_location']==a]; assert len(fde)==1 and fde[0]['address_range']==end-a
body=data[a-base:end-base]; (p/'target.hex').write_text(body.hex()+'\n')
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
ins=list(md.disasm(body,a)); starts={i.address for i in ins}; assert sum(i.size for i in ins)==len(body)
branches=[]; calls=[]
rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
for i in ins:
 if i.mnemonic.startswith('j') and i.operands[0].type==2:
  assert i.operands[0].imm in starts; branches.append([hex(i.address),hex(i.operands[0].imm)])
 if i.mnemonic=='call':
  op=i.operands[0];r={'site':hex(i.address),'instruction':i.bytes.hex(),'operand':i.op_str}
  if op.type==2:r['target']=hex(op.imm)
  elif op.type==3:
   slot=i.address+i.size+op.mem.disp;r['slot']=hex(slot);r['relative_relocation_target']=hex(rel[slot]) if slot in rel else None
  calls.append(r)
callers=[]
for start,stop in [(0x5911890,0x5911b27),(0x5911b30,0x5911dc7)]:
 for i in md.disasm(data[start-base:stop-base],start):
  if i.mnemonic=='call' and i.operands[0].type==2 and i.operands[0].imm==a: callers.append({'site':hex(i.address),'bytes':i.bytes.hex(),'target':hex(a)})
windows=[]
for q in [Path('research/byte-windows.json'),*Path('research/byte-windows').glob('*.json')]:
 j=json.loads(q.read_text(), object_pairs_hook=_strict_object_pairs_265_0004)
 for w in j.get('windows',[]):
  s=w.get('start',0);s=int(s,0) if isinstance(s,str) else s
  z=w.get('end',0);z=int(z,0) if isinstance(z,str) else z
  if s<end and z>a:windows.append(w)
seed=json.load(open('research/catalogue/seed-candidates.json'), object_pairs_hook=_strict_object_pairs_265_0004)
record={'artifact_sha256':digest,'start':hex(a),'end':hex(end),'length':len(body),'sha256':hashlib.sha256(body).hexdigest(),'fde':{'start':hex(fde[0]['initial_location']),'length':fde[0]['address_range']},'instructions':len(ins),'branches':branches,'calls':calls,'callers':callers,'overlapping_windows':windows,'seed_catalogue_summary':str(seed)[:500]}
(p/'target.json').write_text(json.dumps(record,indent=2)+'\n')
print('target',len(body),'instructions',len(ins),'callers',callers,'overlaps',len(windows))
