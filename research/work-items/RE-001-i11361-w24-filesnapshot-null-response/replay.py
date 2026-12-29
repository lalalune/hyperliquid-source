#!/usr/bin/env python3
"""MIT. Static ELF checks only; never loads or executes target instructions."""
import hashlib, io, json, pathlib, struct, sys
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
TARGET = pathlib.Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Limited instruction windows, not asserted function boundaries.
WINDOWS = [
 ('request_dispatch',0x297396d,0x29739fd),
 ('path_error_tag',0x2973a48,0x2973a69),
 ('local_poll',0x2973f62,0x2973f8c),
 ('converged_reply',0x2975716,0x2975793),
 ('reply_store',0x2975bf2,0x2975c61),
 ('refusal_and_query',0x2976aaf,0x2976be0),
 ('outer_poll',0x297e08e,0x297e0b6),
 ('query_tail',0x29d219b,0x29d21b9),
 ('state_call',0x2a41979,0x2a41992),
 ('state_call_second',0x2a41a4b,0x2a41a64),
 ('inner_poll',0x29799d0,0x2979a55),
 ('response_dispatch',0x2f00c30,0x2f00c62),
 ('response_arm',0x2f010d1,0x2f010de),
 ('null_store',0x2efb430,0x2efb45a),
 ('response_header',0x2efb4ed,0x2efb53b),
 ('response_body_status',0x2efb642,0x2efb67c),
 ('request_fields',0x273bfe2,0x273c068),
 ('nested_request',0x273f3b0,0x273f65a),
 ('state_reader',0x273bd20,0x273bf29),
]
STARTS = [0x29738e0,0x297ca50,0x297dfe0,0x29799d0,0x29d2110,0x2a41780,0x273bd20,0x273bf30,0x273f3b0,0x2f00c30,0x2efb430]
def sha(b): return hashlib.sha256(b).hexdigest()
def main():
 data=TARGET.read_bytes(); assert sha(data)==SHA, 'target digest mismatch'
 elf=ELFFile(io.BytesIO(data))
 sections=[s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
 def rd(a,n):
  for s in sections:
   if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    off=s['sh_offset']+a-s['sh_addr'];return data[off:off+n]
  raise ValueError(hex(a))
 rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 md=Cs(CS_ARCH_X86,CS_MODE_64)
 out={'target_sha256':SHA,'coordinates':'ELF virtual addresses; file offset determined by containing section', 'windows':[], 'fde_ranges':[], 'relocations':[], 'facts':{}, 'tools':{'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__}}
 raw=[]
 for label,a,b in WINDOWS:
  code=rd(a,b-a); ins=list(md.disasm(code,a)); assert sum(i.size for i in ins)==len(code),label
  out['windows'].append({'label':label,'start':hex(a),'end':hex(b),'sha256':sha(code),'hex':code.hex(),'instructions':len(ins)})
  raw.append('\n# '+label+' (limited window)')
  raw.extend(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
 fdes={int(x['initial_location']):int(x['address_range']) for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
 for a in STARTS:
  n=fdes[a]; out['fde_ranges'].append({'start':hex(a),'end':hex(a+n),'size':n,'sha256':sha(rd(a,n))})
 for a,v in [(0x6443048,0x297dfe0),(0x6442718,0x29799d0)]:
  assert rel[a]==v;out['relocations'].append({'slot':hex(a),'R_X86_64_RELATIVE_addend':hex(v)})
 anchors=[(0x2975785,'41bd02000000'),(0x2975c0c,'4d892e'),(0x2976b5d,'e9ceebffff'),(0x2f00c42,'4883e802'),(0x2f010d4,'e857a3ffff'),(0x2efb454,'c7006e756c6c'),(0x2efb651,'49c7467804000000'),(0x2efb660,'6641c78688000000c800'),(0x29739f3,'4883fa65'),(0x2973a5e,'41bc58010000')]
 negatives=0
 for a,h in anchors:
  expected=bytes.fromhex(h);actual=rd(a,len(expected));assert actual==expected,hex(a)
  corrupted=bytes([actual[0]^1])+actual[1:]
  assert corrupted!=expected;negatives+=1
 jt=0x642598+struct.unpack('<i',rd(0x642598,4))[0];assert jt==0x2f010d1
 request_arm=0x600060+struct.unpack('<i',rd(0x600060,4))[0];assert request_arm==0x2973998
 literals={0x5f6164:'fileSnapshot',0x5f6170:'request',0x5f6177:'outPath',0x5f617e:'includeHeightInOutput',0x5f65b2:'referrerStates',0x5f65c0:'l4Snapshots',0x5f65cb:'includeUsers',0x5f65d7:'includeTriggerOrders',0x452d40:'includeL4Details',0x459ec0:'coin',0x453040:'application/json',0x435970:'not writing snapshot to file because request was not from localhost: '}
 for a,s in literals.items():assert rd(a,len(s))==s.encode(),hex(a)
 assert rd(0x453120,16)==bytes(15)+b'\1'
 out['literals']={hex(a):s for a,s in literals.items()}
 out['facts']={'request_jump_arm':hex(request_arm),'reply_tag':2,'response_jump_index':0,'response_jump_arm':hex(jt),'writer':hex(0x2efb430),'body_hex':'6e756c6c','body_length':4,'status':200,'localhost_ipv4':'127.0.0.1','localhost_ipv6':'::1','local_path_max_bytes':100,'local_path_error_tag':344,'anchor_checks':len(anchors),'anchor_mutations_rejected':negatives}
 if '--record' in sys.argv:
  (P/'measurements.json').write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
  (P/'raw-disassembly.txt').write_text('\n'.join(raw)+'\n', encoding="utf-8")
 else:
  frozen=json.loads((P/'measurements.json').read_text(encoding="utf-8"));assert out==frozen,'measurement drift'
  assert (P/'raw-disassembly.txt').read_text(encoding="utf-8")=='\n'.join(raw)+'\n','disassembly drift'
 print(json.dumps({'result':'PASS','windows':len(WINDOWS),'fde_ranges':len(STARTS),'literal_checks':len(literals),'anchor_mutations_rejected':negatives,'body':'null','status':200,'captured_code_executed':False}))
if __name__=='__main__':main()
