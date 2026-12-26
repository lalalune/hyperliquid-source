#!/usr/bin/env python3
"""RE-001: map node115 gossip report key object and value handoff"""
import argparse,json,struct
from pathlib import Path
import collect as c

def binding_check(im):
 sec=next(s for s in im.ss if s['name']=='.rela.dyn')
 c.require(sec['size']%24==0,'bad rela size')
 seen={}
 for o in range(sec['offset'],sec['offset']+sec['size'],24):
  a,i,t=struct.unpack_from('<QQq',im.b,o)
  if a in c.BINDINGS:
   c.require(a not in seen,'duplicate binding');seen[a]=(i,t)
 for a,t in c.BINDINGS.items():c.require(seen.get(a)==(8,t),'changed binding: '+hex(a))

EXPECTED_QUALIFICATION_EXACT = {'captured_code_executed_or_emulated': False, 'exported_bytes': 365, 'exported_instructions': 93, 'full_fdes': 1, 'identity_controls_rejected': 2, 'import_writer_mutations_rejected': [], 'instruction_corruptions_rejected': ['key_framing', 'value_handoff', 'reserve_routes'], 'relocation_addend_corruptions_rejected': [], 'retained_records_equal': True, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}

def qualification_exact_mismatch(value):
    return None if value == EXPECTED_QUALIFICATION_EXACT else 'qualification.json'

EXPECTED_TOOLS_EXACT = {'capstone': '5.0.7', 'llvm-objdump': 'LLVM version 23.1.4', 'objdump': 'GNU objdump (GNU Binutils) 2.45', 'python': '3.14.5', 'readelf': 'GNU readelf (GNU Binutils) 2.45'}

def tools_exact_mismatch(value):
    return None if value == EXPECTED_TOOLS_EXACT else 'tools.json'

EXPECTED_SCOPE_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'pins': [{'name': 'key_framing', 'va': '0x5a2ff52', 'bytes': '4839330f84a7000000488b4308c604307b48ffc6488973104839330f84b0000000488b4308c604302248ffc648897310488d3577a2f0faba020000004889dfe87a3567ff488b73104839330f84a1000000488b4308c604302248ffc648897310'}, {'name': 'value_handoff', 'va': '0x5a2ffb2', 'bytes': '4839330f84aa000000488b4308c604303a48ffc6488973104c89ff4c89f6e8fb2a67ff4885c074065b415e415fc3488b73104839330f8499000000488b4b08c604317d48ffc6488973105b415e415fc3'}, {'name': 'reserve_routes', 'va': '0x5a30002', 'bytes': 'ba01000000b90100000041b8010000004889dfe8f639f3ff488b7310e938ffffffba01000000b90100000041b8010000004889dfe8d539f3ff488b7310e92fffffffba01000000b90100000041b8010000004889dfe8b439f3ff488b7310e93effffffba01000000b90100000041b8010000004889dfe89339f3ff488b7310e935ffffffba01000000b90100000041b8010000004889df4989c6e86f39f3ff4c89f0488b7310e940ffffff'}], 'data_pins': []}

def scope_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_EXACT else 'scope.json'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if qualification_exact_mismatch(_exact_json.load(open(_exact_dir / 'qualification.json'))):
     raise AssertionError('qualification.json exact mismatch')
 if tools_exact_mismatch(_exact_json.load(open(_exact_dir / 'tools.json'))):
     raise AssertionError('tools.json exact mismatch')
 if scope_exact_mismatch(_exact_json.load(open(_exact_dir / 'scope.json'))):
     raise AssertionError('scope.json exact mismatch')
 raw=c.TARGET.read_bytes();im=c.Image(raw);record,exports=c.collect(raw,True)
 for name,text in exports.items():c.require(text==(c.PACKET/name).read_text(),'native export differs '+name)
 c.require(record==json.loads((c.PACKET/'records.json').read_text()),'retained record differs')
 scope=c.obligations(im);rejected=[]
 for pin in scope['pins']+scope['data_pins']:
  a=int(pin['va'],16);n=len(bytes.fromhex(pin['bytes']));b=bytearray(raw);b[im.offset(a,n)+n-1]^=1
  try:c.obligations(c.Image(b),only=pin['name'])
  except ValueError as e:c.require(str(e)=='changed obligation: '+pin['name'],'wrong narrow rejection');rejected.append(pin['name'])
  else:raise ValueError('missed instruction/data corruption')
 binding_check(im);binding_rejected=[]
 for r in record['relocation_writers']:
  a=int(r['slot'],16)
  if a not in c.BINDINGS:continue
  b=bytearray(raw);b[int(r['rela_file_offset'],16)+16]^=1
  try:binding_check(c.Image(b))
  except ValueError as e:c.require(str(e)=='changed binding: '+hex(a),'wrong binding rejection');binding_rejected.append(hex(a))
  else:raise ValueError('missed relocation corruption')
 import_rejected=[]
 for r in record['imports']:
  b=bytearray(raw);b[int(r['rela_file_offset'],16)+8]^=1
  try:c.imports(c.Image(b))
  except ValueError:import_rejected.append(r['name'])
  else:raise ValueError('missed imported writer mutation')
 for b in [raw[:-1],bytes([raw[0]^1])+raw[1:]]:
  try:c.collect(b)
  except ValueError as e:c.require(str(e)=='wrong capture','wrong identity rejection')
  else:raise ValueError('missed identity control')
 return {'target_sha256':c.SHA,'retained_records_equal':True,'instruction_corruptions_rejected':rejected,'relocation_addend_corruptions_rejected':binding_rejected,'import_writer_mutations_rejected':import_rejected,'identity_controls_rejected':2,'full_fdes':len(record['owners']),'exported_bytes':sum(o['length'] for o in record['owners']),'exported_instructions':sum(o['instructions'] for o in record['owners']),'captured_code_executed_or_emulated':False}
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--out',type=Path,required=True);o=a.parse_args().out;c.require(not o.exists(),'output must be fresh');r=verify();o.write_text(c.dump(r));print(c.dump(r))
