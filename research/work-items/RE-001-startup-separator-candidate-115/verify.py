#!/usr/bin/env python3
"""RE-001: map node115 startup separator search cursor and validation"""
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

EXPECTED_QUALIFICATION_EXACT = {'captured_code_executed_or_emulated': False, 'exported_bytes': 754, 'exported_instructions': 202, 'full_fdes': 1, 'identity_controls_rejected': 2, 'import_writer_mutations_rejected': ['bcmp'], 'instruction_corruptions_rejected': ['admission', 'candidate_scan', 'full_compare', 'long_dispatch', 'exhaustion'], 'relocation_addend_corruptions_rejected': ['0x64dfcb0'], 'retained_records_equal': True, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}

def qualification_exact_mismatch(value):
    return None if value == EXPECTED_QUALIFICATION_EXACT else 'qualification.json'

EXPECTED_TOOLS_EXACT = {'capstone': '5.0.7', 'llvm-objdump': 'LLVM version 23.1.4', 'objdump': 'GNU objdump (GNU Binutils) 2.45', 'python': '3.14.5', 'readelf': 'GNU readelf (GNU Binutils) 2.45'}

def tools_exact_mismatch(value):
    return None if value == EXPECTED_TOOLS_EXACT else 'tools.json'

EXPECTED_SCOPE_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'pins': [{'name': 'admission', 'va': '0x1531b1e', 'bytes': '4c8b56084c8b4e184d39d10f97c04c8b66104d39e10f92c108c10f8599020000488b0e440fb65e28460fb6741e1f4983fb0548894c24100f83dc010000488d46204889'}, {'name': 'candidate_scan', 'va': '0x1531bf0', 'bytes': '488d51074883e2f84829ca75534c8d40f031d24c8b4c24404d01e10f1f4400004d8b5411f84931da4d89fb4d29d34d09d34d8b14114931da4c89fd4c29d54c09d54d21eb4921eb4d39eb75444883c2104c39c276cbeb39660f1f8400000000004531c0666666662e0f1f84000000000046383401745a49ffc04c39c275f24c8d40f04c39c2768c660f1f8400000000004989d04839d04c8b4c24284c8b5424204c8b5c24180f84380100000f1f44000046383401741a49ffc04c39c075f2e920010000'}, {'name': 'full_compare', 'va': '0x1531cc0', 'bytes': '4d01c449ffc44c8966104c89e54c29dd0f92c04d39d40f97c108c10f85bffeffff488b4424104801e848897c24084889c74889742430488b7424384c89daff15f4dcfa044c8b5c24184c8b5424204c8b4c2428488b742430488b7c240885c00f857bfeffff48896f084c896710b801000000e9a2000000'}, {'name': 'long_dispatch', 'va': '0x1531d37', 'bytes': '48897c24084c89c84c29e04c01e14883f80f771c31d24885c0744344383411744148ffc24839d075f24889c231c0eb374489f74989f54889ce4889c24c89cd4c89d34d89dfff152edffa044d89fb4989da4989e94c89ee488b7c2408eb09'}, {'name': 'exhaustion', 'va': '0x1531da4', 'bytes': '4901d449ffc44c8966104d39dc0f92c04d39d40f97c108c1742d4d39e1488b4c2410b8000000000f836bffffffeb064c894e1031c04889074883c4485b415c415d415e415f5dc3488d0d16b8ec04ba0400000031ff4c89deff156ed7fa04'}], 'data_pins': []}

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
