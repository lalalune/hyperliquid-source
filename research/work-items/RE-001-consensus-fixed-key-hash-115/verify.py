#!/usr/bin/env python3
"""RE-001: map node115 listener 20-byte key hash initialization and finalization"""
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

EXPECTED_F_4E52940_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000004e52940 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef5af0>:', ' 4e52940:\t48 83 ec 48                                     \tsub    rsp,0x48', ' 4e52944:\tf3 0f 6f 07                                     \tmovdqu xmm0,XMMWORD PTR [rdi]', ' 4e52948:\t66 0f 70 c8 44                                  \tpshufd xmm1,xmm0,0x44', ' 4e5294d:\t66 0f ef 0d 9b f9 5f fb                         \tpxor   xmm1,XMMWORD PTR [rip+0xfffffffffb5ff99b]        # 4522f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f6140>', ' 4e52955:\t66 0f 7f 0c 24                                  \tmovdqa XMMWORD PTR [rsp],xmm1', ' 4e5295a:\t66 0f 70 c8 ee                                  \tpshufd xmm1,xmm0,0xee', ' 4e5295f:\t66 0f ef 0d 59 e8 5f fb                         \tpxor   xmm1,XMMWORD PTR [rip+0xfffffffffb5fe859]        # 4511c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f7270>', ' 4e52967:\t66 0f 7f 4c 24 10                               \tmovdqa XMMWORD PTR [rsp+0x10],xmm1', ' 4e5296d:\t66 0f 7f 44 24 20                               \tmovdqa XMMWORD PTR [rsp+0x20],xmm0', ' 4e52973:\t66 0f ef c0                                     \tpxor   xmm0,xmm0', ' 4e52977:\t66 0f 7f 44 24 30                               \tmovdqa XMMWORD PTR [rsp+0x30],xmm0', ' 4e5297d:\t48 c7 44 24 40 00 00 00 00                      \tmov    QWORD PTR [rsp+0x40],0x0', ' 4e52986:\t48 89 e7                                        \tmov    rdi,rsp', ' 4e52989:\tba 14 00 00 00                                  \tmov    edx,0x14', ' 4e5298e:\te8 3d c1 07 00                                  \tcall   4ecead0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xe79960>', ' 4e52993:\t48 8b 7c 24 30                                  \tmov    rdi,QWORD PTR [rsp+0x30]', ' 4e52998:\t48 c1 e7 38                                     \tshl    rdi,0x38', ' 4e5299c:\t48 0b 7c 24 38                                  \tor     rdi,QWORD PTR [rsp+0x38]', ' 4e529a1:\t48 8b 54 24 10                                  \tmov    rdx,QWORD PTR [rsp+0x10]', ' 4e529a6:\t48 8b 4c 24 18                                  \tmov    rcx,QWORD PTR [rsp+0x18]', ' 4e529ab:\t48 31 f9                                        \txor    rcx,rdi', ' 4e529ae:\t48 8b 04 24                                     \tmov    rax,QWORD PTR [rsp]', ' 4e529b2:\t48 01 d0                                        \tadd    rax,rdx', ' 4e529b5:\t48 8b 74 24 08                                  \tmov    rsi,QWORD PTR [rsp+0x8]', ' 4e529ba:\t48 c1 c2 0d                                     \trol    rdx,0xd', ' 4e529be:\t48 01 ce                                        \tadd    rsi,rcx', ' 4e529c1:\t48 31 c2                                        \txor    rdx,rax', ' 4e529c4:\t48 c1 c1 10                                     \trol    rcx,0x10', ' 4e529c8:\t48 31 f1                                        \txor    rcx,rsi', ' 4e529cb:\t48 c1 c0 20                                     \trol    rax,0x20', ' 4e529cf:\t48 01 d6                                        \tadd    rsi,rdx', ' 4e529d2:\t48 01 c8                                        \tadd    rax,rcx', ' 4e529d5:\t48 c1 c2 11                                     \trol    rdx,0x11', ' 4e529d9:\t48 31 f2                                        \txor    rdx,rsi', ' 4e529dc:\t48 c1 c1 15                                     \trol    rcx,0x15', ' 4e529e0:\t48 c1 c6 20                                     \trol    rsi,0x20', ' 4e529e4:\t48 31 c1                                        \txor    rcx,rax', ' 4e529e7:\t48 31 f8                                        \txor    rax,rdi', ' 4e529ea:\t48 81 f6 ff 00 00 00                            \txor    rsi,0xff', ' 4e529f1:\t48 01 d0                                        \tadd    rax,rdx', ' 4e529f4:\t48 01 ce                                        \tadd    rsi,rcx', ' 4e529f7:\t48 c1 c2 0d                                     \trol    rdx,0xd', ' 4e529fb:\t48 31 c2                                        \txor    rdx,rax', ' 4e529fe:\t48 c1 c1 10                                     \trol    rcx,0x10', ' 4e52a02:\t48 c1 c0 20                                     \trol    rax,0x20', ' 4e52a06:\t48 31 f1                                        \txor    rcx,rsi', ' 4e52a09:\t48 01 d6                                        \tadd    rsi,rdx', ' 4e52a0c:\t48 c1 c2 11                                     \trol    rdx,0x11', ' 4e52a10:\t48 01 c8                                        \tadd    rax,rcx', ' 4e52a13:\t48 31 f2                                        \txor    rdx,rsi', ' 4e52a16:\t48 c1 c1 15                                     \trol    rcx,0x15', ' 4e52a1a:\t48 31 c1                                        \txor    rcx,rax', ' 4e52a1d:\t48 c1 c6 20                                     \trol    rsi,0x20', ' 4e52a21:\t48 01 d0                                        \tadd    rax,rdx', ' 4e52a24:\t48 01 ce                                        \tadd    rsi,rcx', ' 4e52a27:\t48 c1 c2 0d                                     \trol    rdx,0xd', ' 4e52a2b:\t48 31 c2                                        \txor    rdx,rax', ' 4e52a2e:\t48 c1 c1 10                                     \trol    rcx,0x10', ' 4e52a32:\t48 c1 c0 20                                     \trol    rax,0x20', ' 4e52a36:\t48 31 f1                                        \txor    rcx,rsi', ' 4e52a39:\t48 01 d6                                        \tadd    rsi,rdx', ' 4e52a3c:\t48 c1 c2 11                                     \trol    rdx,0x11', ' 4e52a40:\t48 01 c8                                        \tadd    rax,rcx', ' 4e52a43:\t48 31 f2                                        \txor    rdx,rsi', ' 4e52a46:\t48 c1 c1 15                                     \trol    rcx,0x15', ' 4e52a4a:\t48 31 c1                                        \txor    rcx,rax', ' 4e52a4d:\t48 c1 c6 20                                     \trol    rsi,0x20', ' 4e52a51:\t48 01 d0                                        \tadd    rax,rdx', ' 4e52a54:\t48 01 ce                                        \tadd    rsi,rcx', ' 4e52a57:\t48 c1 c2 0d                                     \trol    rdx,0xd', ' 4e52a5b:\t48 31 c2                                        \txor    rdx,rax', ' 4e52a5e:\t48 c1 c1 10                                     \trol    rcx,0x10', ' 4e52a62:\t48 31 f1                                        \txor    rcx,rsi', ' 4e52a65:\t48 01 d6                                        \tadd    rsi,rdx', ' 4e52a68:\t48 c1 c2 11                                     \trol    rdx,0x11', ' 4e52a6c:\t48 c1 c1 15                                     \trol    rcx,0x15', ' 4e52a70:\t48 89 f0                                        \tmov    rax,rsi', ' 4e52a73:\t48 c1 c0 20                                     \trol    rax,0x20', ' 4e52a77:\t48 31 d0                                        \txor    rax,rdx', ' 4e52a7a:\t48 31 c8                                        \txor    rax,rcx', ' 4e52a7d:\t48 31 f0                                        \txor    rax,rsi', ' 4e52a80:\t48 83 c4 48                                     \tadd    rsp,0x48', ' 4e52a84:\tc3                                              \tret']

def f_4e52940_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_4E52940_GNU_TXT_EXACT else '4e52940.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_4e52940_gnu_txt_exact_mismatch(open(_exact_dir / '4e52940.gnu.txt').read().splitlines()):
     raise AssertionError('4e52940.gnu.txt exact mismatch')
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
