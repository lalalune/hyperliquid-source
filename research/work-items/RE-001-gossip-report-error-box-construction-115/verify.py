#!/usr/bin/env python3
"""RE-001: map node115 report error box construction and unwind ownership"""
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

EXPECTED_F_5C54780_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000005c54780 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3cb0>:', ' 5c54780:\t53                                              \tpush   rbx', ' 5c54781:\t48 83 ec 30                                     \tsub    rsp,0x30', ' 5c54785:\t48 c7 44 24 08 01 00 00 00                      \tmov    QWORD PTR [rsp+0x8],0x1', ' 5c5478e:\t48 89 7c 24 10                                  \tmov    QWORD PTR [rsp+0x10],rdi', ' 5c54793:\t0f 57 c0                                        \txorps  xmm0,xmm0', ' 5c54796:\t0f 11 44 24 20                                  \tmovups XMMWORD PTR [rsp+0x20],xmm0', ' 5c5479b:\tbf 28 00 00 00                                  \tmov    edi,0x28', ' 5c547a0:\tff 15 da ac 88 00                               \tcall   QWORD PTR [rip+0x88acda]        # 64df480 <__register_atfork@plt+0xed8f0>', ' 5c547a6:\t48 85 c0                                        \ttest   rax,rax', ' 5c547a9:\t74 20                                           \tje     5c547cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3c65>', ' 5c547ab:\t48 8b 4c 24 28                                  \tmov    rcx,QWORD PTR [rsp+0x28]', ' 5c547b0:\t48 89 48 20                                     \tmov    QWORD PTR [rax+0x20],rcx', ' 5c547b4:\t0f 10 44 24 08                                  \tmovups xmm0,XMMWORD PTR [rsp+0x8]', ' 5c547b9:\t0f 10 4c 24 18                                  \tmovups xmm1,XMMWORD PTR [rsp+0x18]', ' 5c547be:\t0f 11 48 10                                     \tmovups XMMWORD PTR [rax+0x10],xmm1', ' 5c547c2:\t0f 11 00                                        \tmovups XMMWORD PTR [rax],xmm0', ' 5c547c5:\t48 83 c4 30                                     \tadd    rsp,0x30', ' 5c547c9:\t5b                                              \tpop    rbx', ' 5c547ca:\tc3                                              \tret', ' 5c547cb:\tbf 08 00 00 00                                  \tmov    edi,0x8', ' 5c547d0:\tbe 28 00 00 00                                  \tmov    esi,0x28', ' 5c547d5:\tff 15 b5 ac 88 00                               \tcall   QWORD PTR [rip+0x88acb5]        # 64df490 <__register_atfork@plt+0xed900>', ' 5c547db:\t0f 0b                                           \tud2', ' 5c547dd:\t48 89 c3                                        \tmov    rbx,rax', ' 5c547e0:\t48 8d 7c 24 08                                  \tlea    rdi,[rsp+0x8]', ' 5c547e5:\te8 f6 00 00 00                                  \tcall   5c548e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3b50>', ' 5c547ea:\t48 89 df                                        \tmov    rdi,rbx', ' 5c547ed:\te8 5e c2 79 00                                  \tcall   63f0a50 <_Unwind_Resume@plt>', ' 5c547f2:\tff 15 c8 ac 88 00                               \tcall   QWORD PTR [rip+0x88acc8]        # 64df4c0 <__register_atfork@plt+0xed930>']

def f_5c54780_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_5C54780_GNU_TXT_EXACT else '5c54780.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_5c54780_gnu_txt_exact_mismatch(open(_exact_dir / '5c54780.gnu.txt').read().splitlines()):
     raise AssertionError('5c54780.gnu.txt exact mismatch')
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
