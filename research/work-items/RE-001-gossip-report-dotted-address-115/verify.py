#!/usr/bin/env python3
"""RE-001: map node115 gossip report dotted four-byte value formatting"""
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

EXPECTED_FRAMES_EXACT = ['002a76e4 0000000000000040 002a76e8 FDE cie=00000000 pc=00000000050a2ad0..00000000050a2c4e', '  DW_CFA_advance_loc: 1 to 00000000050a2ad1', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 00000000050a2ad3', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 00000000050a2ad5', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 00000000050a2ad7', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 1 to 00000000050a2ad8', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 4 to 00000000050a2adc', '  DW_CFA_def_cfa_offset: 64', '  DW_CFA_offset: r3 (rbx) at cfa-48', '  DW_CFA_offset: r12 (r12) at cfa-40', '  DW_CFA_offset: r14 (r14) at cfa-32', '  DW_CFA_offset: r15 (r15) at cfa-24', '  DW_CFA_offset: r6 (rbp) at cfa-16', '  DW_CFA_advance_loc2: 295 to 00000000050a2c03', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 1 to 00000000050a2c04', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 00000000050a2c06', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 00000000050a2c08', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 00000000050a2c0a', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 1 to 00000000050a2c0b', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 1 to 00000000050a2c0c', '  DW_CFA_def_cfa_offset: 64']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_SCOPE_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'pins': [{'name': 'four_bytes_and_first_decimal', 'va': '0x50a2adf', 'bytes': '48b82e2e2e2e2e2e2e2e4889442407488904240fb60f0fb64701440fb67f020fb66f034883f96376308d14898d14d1c1ea0c6bf2644028f10fb6c980ca30881424488d15d58787fb0fb70c4a66894c240141bc03000000eb2880f9097617488d15b88787fb0fb70c4a66890c2441bc02000000eb0c80c930880c2441bc01000000'}, {'name': 'remaining_decimal', 'va': '0x50a2b60', 'bytes': '41be0e000000ba0e0000004c29e24a8d342448ffc60fb6f8e8c30700004901c449ffc4ba0e0000004c29e24a8d342448ffc6410fb6ffe8a50700004e8d3c2049ffc74d29fe4a8d343c48ffc6400fb6fd4c89f2e8880700004a8d143848ffc2'}, {'name': 'quoted_output', 'va': '0x50a2bbf', 'bytes': '488b1b488b73104839337441488b4308c604302248ffc6488973104889e64889dfe82b090000488b73104839337442488b4308c604302248ffc64889731031c04883c4105b415c415e415f5dc3'}], 'data_pins': [{'name': 'decimal_pairs', 'va': '0x91b2fc', 'bytes': '3030303130323033303430353036303730383039313031313132313331343135313631373138313932303231323232333234323532363237323832393330333133323333333433353336333733383339343034313432343334343435343634373438343935303531353235333534353535363537353835393630363136323633363436353636363736383639373037313732373337343735373637373738373938303831383238333834383538363837383838393930393139323933393439353936393739383939'}]}

def scope_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_EXACT else 'scope.json'

EXPECTED_QUALIFICATION_EXACT = {'captured_code_executed_or_emulated': False, 'exported_bytes': 382, 'exported_instructions': 106, 'full_fdes': 1, 'identity_controls_rejected': 2, 'import_writer_mutations_rejected': [], 'instruction_corruptions_rejected': ['four_bytes_and_first_decimal', 'remaining_decimal', 'quoted_output', 'decimal_pairs'], 'relocation_addend_corruptions_rejected': [], 'retained_records_equal': True, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}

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
