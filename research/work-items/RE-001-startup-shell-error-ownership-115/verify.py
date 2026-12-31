#!/usr/bin/env python3
"""RE-001: map node115 startup output error formatting and owned cleanup"""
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

EXPECTED_F_1536A10_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000001536a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4811a20>:', ' 1536a10:\t53                                              \tpush   rbx', ' 1536a11:\t48 83 ec 30                                     \tsub    rsp,0x30', ' 1536a15:\t48 89 74 24 08                                  \tmov    QWORD PTR [rsp+0x8],rsi', ' 1536a1a:\t48 89 7c 24 10                                  \tmov    QWORD PTR [rsp+0x10],rdi', ' 1536a1f:\t48 8d 05 ea b3 ff ff                            \tlea    rax,[rip+0xffffffffffffb3ea]        # 1531e10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4816620>', ' 1536a26:\t48 89 44 24 18                                  \tmov    QWORD PTR [rsp+0x18],rax', ' 1536a2b:\t48 8d 44 24 08                                  \tlea    rax,[rsp+0x8]', ' 1536a30:\t48 89 44 24 20                                  \tmov    QWORD PTR [rsp+0x20],rax', ' 1536a35:\t48 8b 05 74 8a fa 04                            \tmov    rax,QWORD PTR [rip+0x4fa8a74]        # 64df4b0 <__register_atfork@plt+0xed920>', ' 1536a3c:\t48 89 44 24 28                                  \tmov    QWORD PTR [rsp+0x28],rax', ' 1536a41:\t48 8d 3d 67 ab ef fe                            \tlea    rdi,[rip+0xfffffffffeefab67]        # 4315af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5916e81>', ' 1536a48:\t48 8d 74 24 10                                  \tlea    rsi,[rsp+0x10]', ' 1536a4d:\te8 be 72 00 00                                  \tcall   153dd10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x480a720>', ' 1536a52:\t48 89 c3                                        \tmov    rbx,rax', ' 1536a55:\t48 8d 7c 24 08                                  \tlea    rdi,[rsp+0x8]', ' 1536a5a:\te8 21 19 00 00                                  \tcall   1538380 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x48100b0>', ' 1536a5f:\t48 89 d8                                        \tmov    rax,rbx', ' 1536a62:\t48 83 c4 30                                     \tadd    rsp,0x30', ' 1536a66:\t5b                                              \tpop    rbx', ' 1536a67:\tc3                                              \tret', ' 1536a68:\t48 89 c3                                        \tmov    rbx,rax', ' 1536a6b:\t48 8d 7c 24 08                                  \tlea    rdi,[rsp+0x8]', ' 1536a70:\te8 0b 19 00 00                                  \tcall   1538380 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x48100b0>', ' 1536a75:\t48 89 df                                        \tmov    rdi,rbx', ' 1536a78:\te8 d3 9f eb 04                                  \tcall   63f0a50 <_Unwind_Resume@plt>', ' 1536a7d:\tff 15 3d 8a fa 04                               \tcall   QWORD PTR [rip+0x4fa8a3d]        # 64df4c0 <__register_atfork@plt+0xed930>']

def f_1536a10_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_1536A10_GNU_TXT_EXACT else '1536a10.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_1536a10_gnu_txt_exact_mismatch(open(_exact_dir / '1536a10.gnu.txt').read().splitlines()):
     raise AssertionError('1536a10.gnu.txt exact mismatch')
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
