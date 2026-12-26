#!/usr/bin/env python3
"""RE-001: map node115 startup command rendering and temporary ownership"""

EXPECTED_FRAMES_EXACT = ['003b030c 0000000000000050 00019be4 FDE cie=0039672c pc=00000000015b0450..00000000015b0625', '  Augmentation data:     93 7d 12 ff', '  DW_CFA_advance_loc: 1 to 00000000015b0451', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 00000000015b0453', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 00000000015b0455', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 00000000015b0457', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 00000000015b0459', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 1 to 00000000015b045a', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 7 to 00000000015b0461', '  DW_CFA_def_cfa_offset: 224', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_offset: r12 (r12) at cfa-48', '  DW_CFA_offset: r13 (r13) at cfa-40', '  DW_CFA_offset: r14 (r14) at cfa-32', '  DW_CFA_offset: r15 (r15) at cfa-24', '  DW_CFA_offset: r6 (rbp) at cfa-16', '  DW_CFA_advance_loc2: 420 to 00000000015b0605', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 1 to 00000000015b0606', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 2 to 00000000015b0608', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 00000000015b060a', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 00000000015b060c', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 00000000015b060e', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 1 to 00000000015b060f', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 1 to 00000000015b0610', '  DW_CFA_def_cfa_offset: 224', '  DW_CFA_nop', '  DW_CFA_nop']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_QUALIFICATION_EXACT = {'captured_code_executed_or_emulated': False, 'exported_bytes': 469, 'exported_instructions': 119, 'full_fdes': 1, 'identity_controls_rejected': 2, 'import_writer_mutations_rejected': [], 'instruction_corruptions_rejected': ['helper_record', 'failure_cleanup', 'join_handoff', 'success_cleanup', 'result', 'separator'], 'relocation_addend_corruptions_rejected': ['0x64df4a0'], 'retained_records_equal': True, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}

def qualification_exact_mismatch(value):
    return None if value == EXPECTED_QUALIFICATION_EXACT else 'qualification.json'

EXPECTED_SCOPE_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'pins': [{'name': 'helper_record', 'va': '0x15b0473', 'bytes': 'c644240f00488954244048894c2448488d4424204889442450488d44240f4889442458488d7c2428488d742440e89b0bf9ff807c240f01'}, {'name': 'failure_cleanup', 'va': '0x15b04aa', 'bytes': '75494c8b7424304c8b7c24384d85ff0f84e30000004d8d6e08488b2dd6eff204eb110f1f40004983c51849ffcf0f84c5000000498b75f84c39e674ea4885f674e5498b7d0031d2ffd5ebdb'}, {'name': 'join_handoff', 'va': '0x15b04f5', 'bytes': '488d4424304c8b6c24280f10000f298424800000004d39e50f84e50000000f288424800000000f114424704c896c2468488b7424704c8b7c2478488d0d9487ebfe488dbc249000000048897424104c89fae8b5cbf5ff'}, {'name': 'success_cleanup', 'va': '0x15b0565', 'bytes': '4d85ff7457488b442410488d68084c8b3526eff204eb0d0f1f40004883c51849ffcf7438488b75f84c39e674ee4885f674e9488b7d0031d241ffd6ebde488b4424284885c0744c48c1e003488d34404c89f731d2ff15e1eef204eb37'}, {'name': 'result', 'va': '0x15b05c1', 'bytes': '4d85ed741c49c1e5034a8d346d000000004c01ee488b7c241031d2ff15beeef204488b4424184c39e0740c0f284424400f1143084989c44c89'}], 'data_pins': [{'name': 'separator', 'va': '0x468cca', 'bytes': '20'}]}

def scope_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_EXACT else 'scope.json'

EXPECTED_TOOLS_EXACT = {'capstone': '5.0.7', 'llvm-objdump': 'LLVM version 23.1.4', 'objdump': 'GNU objdump (GNU Binutils) 2.45', 'python': '3.14.5', 'readelf': 'GNU readelf (GNU Binutils) 2.45'}

def tools_exact_mismatch(value):
    return None if value == EXPECTED_TOOLS_EXACT else 'tools.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if qualification_exact_mismatch(__import__('json').loads((_packet / 'qualification.json').read_text())):
        raise SystemExit('qualification.json exact mismatch')
    if scope_exact_mismatch(__import__('json').loads((_packet / 'scope.json').read_text())):
        raise SystemExit('scope.json exact mismatch')
    if tools_exact_mismatch(__import__('json').loads((_packet / 'tools.json').read_text())):
        raise SystemExit('tools.json exact mismatch')

_exact_packet_check()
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

def verify():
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
