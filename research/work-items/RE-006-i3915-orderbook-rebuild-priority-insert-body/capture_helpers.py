import json,hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
p=Path('research/work-items/RE-006-i3915-orderbook-rebuild-priority-insert-body')
assert hashlib.sha256(Path('artifacts/node/115/hl-node').read_bytes()).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
with open('artifacts/node/115/hl-node','rb') as f:
 e=ELFFile(f);s=e.get_section_by_name('.text');data=s.data();base=s['sh_addr'];wanted={0x5ba3a60:'9from_iter17hd84',0x51da3a0:'10dying_next17',0x57fa600:'16binary_search_by17',0x5167840:'9from_iter17h6cb',0x57ef760:'10insert_mut17',0x51edf20:'12insert_entry17'};out=[]
 for x in e.get_dwarf_info().EH_CFI_entries():
  if isinstance(x,FDE) and x['initial_location'] in wanted:
   a=x['initial_location'];n=x['address_range'];out.append({'start':hex(a),'length':n,'sha256':hashlib.sha256(data[a-base:a-base+n]).hexdigest(),'candidate_symbol_fragment':wanted[a],'binding_status':'structural-role hypothesis; raw hash equality checked separately'})
assert len(out)==6
(p/'helpers.json').write_text(json.dumps(out,indent=2)+'\n')
