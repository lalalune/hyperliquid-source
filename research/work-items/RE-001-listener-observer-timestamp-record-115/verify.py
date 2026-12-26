#!/usr/bin/env python3
"""RE-001: map node115 listener timestamp conversion error and day record"""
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

EXPECTED_FRAMES_EXACT = ['0000a558 0000000000000034 0000a55c FDE cie=00000000 pc=00000000015027d0..00000000015028e1', '  DW_CFA_advance_loc: 2 to 00000000015027d2', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 00000000015027d4', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 1 to 00000000015027d5', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 7 to 00000000015027dc', '  DW_CFA_def_cfa_offset: 240', '  DW_CFA_offset: r3 (rbx) at cfa-32', '  DW_CFA_offset: r14 (r14) at cfa-24', '  DW_CFA_offset: r15 (r15) at cfa-16', '  DW_CFA_advance_loc1: 242 to 00000000015028ce', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 1 to 00000000015028cf', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 00000000015028d1', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 00000000015028d3', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 1 to 00000000015028d4', '  DW_CFA_def_cfa_offset: 240', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_SCOPE_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'pins': [{'name': 'input_admission', 'va': '0x15027df', 'bytes': '488d7c2420ff1546e1fd04837c2420020f8497000000488b8424a0000000483d00ca9a3b0f838f000000488b8c249800000048890c248944240848c74424'}, {'name': 'difference_and_conversion', 'va': '0x1502819', 'bytes': '48c744241000000000c744241800000000488d7c24204889e6488d542410e8d41978044c8b742428837c242001745e4c89f048c1e820756341bf07452ec24d0faffe49c1ef30418dbf3bf90a00ff1584d7fd04'}, {'name': 'record_and_errors', 'va': '0x1502870', 'bytes': '4169cf805101004129ce89430444897308c7430c0000000031c0eb36488b7c2428e8eaa0fcffeb21488d3db10afc04e8dca0fcffeb138b7424304c89f7e87e9ffcffeb05e837a1fcff48894308b80100000089034889d84881c4d00000005b415e415fc3488d3db5bdef04ff154fcffd04'}], 'data_pins': []}

def scope_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_EXACT else 'scope.json'

EXPECTED_QUALIFICATION_EXACT = {'captured_code_executed_or_emulated': False, 'exported_bytes': 273, 'exported_instructions': 63, 'full_fdes': 1, 'identity_controls_rejected': 2, 'import_writer_mutations_rejected': [], 'instruction_corruptions_rejected': ['input_admission', 'difference_and_conversion', 'record_and_errors'], 'relocation_addend_corruptions_rejected': ['0x64dfff0', '0x64e0930'], 'retained_records_equal': True, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}

def qualification_exact_mismatch(value):
    return None if value == EXPECTED_QUALIFICATION_EXACT else 'qualification.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if scope_exact_mismatch(__import__('json').loads((_packet / 'scope.json').read_text())):
        raise SystemExit('scope.json exact mismatch')
    if qualification_exact_mismatch(__import__('json').loads((_packet / 'qualification.json').read_text())):
        raise SystemExit('qualification.json exact mismatch')

def verify():
 _exact_packet_check()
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
