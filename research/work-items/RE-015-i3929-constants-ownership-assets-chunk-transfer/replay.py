#!/usr/bin/env python3
"""MIT; offline static evidence replay. Never executes the captured ELF."""
import hashlib, io, json, platform, sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
P = Path(__file__).parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS = [(0x44789d0,0x447946b),(0x3d9c150,0x3d9c4ae),(0x3ebda40,0x3ebdd0a),(0x43bd910,0x43bd99e)]
# Independently reviewed operands, not generated from the observation snapshot.
EXPECT = '''
4478a2a mov eax, dword ptr [rbx + 0x50]
4478a35 movzx eax, byte ptr [rbx + 0x48]
4478a45 movups xmm0, xmmword ptr [r14 + 0x68]
4478a4a mov qword ptr [rsp + 0x18], 0
4478a53 mov qword ptr [rsp + 0x20], 8
4478a5c mov qword ptr [rsp + 0x28], 0
4478a65 movups xmmword ptr [rsp + 0x60], xmm0
4478a6a lea rax, [rsp + 0x17]
4478a6f mov qword ptr [rsp + 0x70], rax
4478a74 lea rdi, [rsp + 0x18]
4478a79 lea rsi, [rsp + 0x60]
4478a7e call 0x3d9c150
4478a83 movups xmm0, xmmword ptr [rsp + 0x18]
4478a88 movaps xmmword ptr [rsp + 0x60], xmm0
4478a8d mov rax, qword ptr [rsp + 0x28]
4478a92 mov qword ptr [rsp + 0x70], rax
4478a9f lea rsi, [rsp + 0x60]
4478aa4 call 0x3cc5ab0
3d9c161 mov r13, rdi
3d9c164 movups xmm0, xmmword ptr [rsi]
3d9c16c mov rax, qword ptr [rsi + 0x10]
3d9c175 mov r12, qword ptr [rsp + 0x20]
3d9c17a mov r15, qword ptr [rsp + 0x28]
3d9c1a5 lea r10, [rsp + 0x30]
3d9c1aa lea r11, [rsp + 0x10]
3d9c1d5 mov r8d, 1
3d9c1db mov rsi, r15
3d9c1de xor edx, edx
3d9c1e0 mov r9, r12
3d9c1e3 push r11
3d9c1e5 push r10
3d9c1e7 push r15
3d9c1e9 call 0x3ebda40
3d9c210 sub rax, 1
3d9c214 jb 0x3d9c237
3d9c216 mov rdx, qword ptr [rcx]
3d9c219 test rdx, rdx
3d9c21c je 0x3d9c237
3d9c21e lea rcx, [rdx + 0x18]
3d9c222 add r14, qword ptr [rdx + 0x10]
3d9c226 jae 0x3d9c210
3d9c235 ud2
3d9c237 mov rax, qword ptr [r13]
3d9c23b mov rsi, qword ptr [r13 + 0x10]
3d9c23f sub rax, rsi
3d9c242 cmp r14, rax
3d9c245 ja 0x3d9c44e
3d9c28f mov r14, qword ptr [rdi + 0x18]
3d9c298 mov qword ptr [r14 + 0x20], 0
3d9c2b9 mov rbp, qword ptr [rdi]
3d9c2bc movups xmm0, xmmword ptr [rdi + 8]
3d9c2c5 mov esi, 0x28
3d9c2d5 neg rax
3d9c2d8 jo 0x3d9c393
3d9c2ff mov rax, qword ptr [r13]
3d9c306 mov r13, qword ptr [r13 + 0x10]
3d9c30a sub rax, r13
3d9c30d cmp r12, rax
3d9c310 ja 0x3d9c374
3d9c312 test r12, r12
3d9c315 je 0x3d9c340
3d9c317 lea rdi, [r13*2]
3d9c31f add rdi, r13
3d9c322 shl rdi, 4
3d9c326 add rdi, qword ptr [r15 + 8]
3d9c32a mov rax, r12
3d9c32d shl rax, 4
3d9c331 lea rdx, [rax + rax*2]
3d9c335 mov rsi, qword ptr [rsp + 0x48]
3d9c340 add r13, r12
3d9c343 mov qword ptr [r15 + 0x10], r13
3d9c347 test rbp, rbp
3d9c34d je 0x3d9c280
3d9c353 shl rbp, 4
3d9c357 lea rsi, [rbp*2]
3d9c35f add rsi, rbp
3d9c374 mov ecx, 8
3d9c379 mov r8d, 0x30
3d9c388 call 0x43bd910
3d9c391 jmp 0x3d9c317
3d9c3c0 mov esi, 0x28
3d9c3f3 add r12, 0x20
3d9c400 add r12, 0x30
3d9c409 mov rax, qword ptr [r12 - 8]
3d9c413 mov rdi, qword ptr [r12]
3d9c417 shl rax, 3
3d9c41b lea rsi, [rax + rax*8]
3d9c438 mov rdi, qword ptr [r14 + 8]
3d9c43c shl rax, 4
3d9c440 lea rsi, [rax + rax*2]
3d9c44e mov ecx, 8
3d9c453 mov r8d, 0x30
3d9c45f call 0x43bd910
3d9c464 jmp 0x3d9c24b
3d9c484 call 0x3d88140
3d9c48c call 0x45922d0
3d9c49b call 0x45922d0
3d9c4a3 call 0x63f0a50
3ebda79 shr rsi, 1
3ebda7c cmp rsi, r8
3ebda7f jae 0x3ebdaea
3ebdb50 sub r14, rsi
3ebdb53 jb 0x3ebdcf1
3ebdb59 imul rax, rsi, 0x98
3ebdb60 add rax, r9
3ebdc09 mov qword ptr [rsi + 0x18], rdi
3ebdc0d mov qword ptr [rdi + 0x20], rsi
3ebdc11 add rcx, rdx
43bd927 add rdx, rsi
43bd92a jb 0x43bd91f
43bd92f mov rsi, qword ptr [rdi]
43bd932 lea rax, [rsi + rsi]
43bd936 cmp rdx, rax
43bd939 cmova rax, rdx
43bd93f cmp r9, 0x401
43bd946 setb cl
43bd949 cmp r9, 1
43bd94d lea rcx, [rcx + rcx*2 + 1]
43bd952 mov ebx, 8
43bd957 cmovne rbx, rcx
43bd95b cmp rax, rbx
43bd95e cmova rbx, rax
43bd96f call 0x43bd550
43bd97f mov qword ptr [r14 + 8], rax
43bd983 mov qword ptr [r14], rbx
'''
REFS = {0x4478a23:0x64e0918,0x3d9c22f:0x64df520,0x3d9c2cc:0x64df4a0,0x3d9c33a:0x64df508,0x3d9c369:0x64df4a0}

def main():
 data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert hashlib.sha256(data).hexdigest() == SHA
 elf = ELFFile(io.BytesIO(data)); sections = list(elf.iter_sections())
 def offset(a,n=1):
  s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  return s['sh_offset']+a-s['sh_addr']
 rel={r['r_offset']:r for s in sections if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 for a,t in [(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0),(0x64df4a0,0x635de30)]:
  assert rel[a]['r_info_type']==8 and rel[a]['r_addend']==t
 assert rel[0x64df508]['r_info_type']==6
 assert elf.get_section_by_name('.dynsym').get_symbol(rel[0x64df508]['r_info_sym']).name=='memcpy'
 _, fs, _ = fde_extents(data); fs={f['start']:f for f in fs}
 md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
 expected={int(s.split(' ',1)[0],16):s.split(' ',1)[1] for s in EXPECT.strip().splitlines()}
 def inspect(buf):
  ins={}; bodies=[]; edges=[]
  for a,b in BOUNDS:
   f=fs[a]; assert f['end']==b
   raw=buf[offset(a,b-a):offset(a,b-a)+b-a]; ii=list(md.disasm(raw,a))
   assert sum(i.size for i in ii)==b-a
   ins.update({i.address:i for i in ii})
   bodies.append(dict(start=hex(a),end=hex(b),offset=hex(offset(a)),fde=hex(f['fde']),lsda=hex(f['lsda']) if f['lsda'] else None,sha256=hashlib.sha256(raw).hexdigest()))
   # Only the new appender's complete direct local CFG; not exception reachability.
   if a==0x3d9c150:
    starts={i.address for i in ii}
    for i in ii:
     if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
      target=i.operands[0].imm; assert target in starts
      edges.append([hex(i.address),i.mnemonic,hex(target)])
  for a,op in expected.items():
   i=ins[a]; actual=(i.mnemonic+' '+i.op_str).strip()
   assert actual==op,(hex(a),actual,op)
  for a,t in REFS.items():
   i=ins[a]
   assert [i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]==[t]
  rows=[f'{a:x} {ins[a].bytes.hex()} {ins[a].mnemonic} {ins[a].op_str}'.rstrip() for a in sorted(set(expected)|set(REFS))]
  return dict(target=SHA,functions=bodies,selected_instructions=rows,appender_direct_cfg=edges)
 result=inspect(data)
 result["relocations"]=[dict(slot=hex(a),kind=rel[a]["r_info_type"],addend=hex(rel[a]["r_addend"]),symbol=elf.get_section_by_name(".dynsym").get_symbol(rel[a]["r_info_sym"]).name) for a in (0x64e0918,0x64f06c0,0x64df4a0,0x64df508)]
 controls=[]
 for label,a in [('config-slot',0x4478a23),('input-field',0x4478a45),('helper-edge',0x4478a7e),('producer-edge',0x3d9c1e9),('chunk-length',0x3d9c222),('overflow-edge',0x3d9c226),('node-size',0x3d9c2c5),('sentinel-edge',0x3d9c2d8),('output-stride',0x3d9c322),('memcpy-slot',0x3d9c33a),('reserve-stride',0x3d9c379),('nested-stride',0x3d9c417),('input-stride',0x3ebdb59),('link-back',0x3ebdc0d),('grow-overflow',0x43bd92a)]:
  i=next(md.disasm(data[offset(a):offset(a)+15],a)); bad=bytearray(data); bad[offset(a)+i.size-1]^=1
  try:inspect(bad)
  except (AssertionError,KeyError): controls.append(label)
  else:raise AssertionError('accepted corruption: '+label)
 # Algebraic boundary controls grounded in the asserted address calculations.
 # These do not execute captured code or claim allocator behavior.
 M=(1<<64)-1; cases=0
 for n in [0,1,2,3,4,255,(1<<63)//48-1,(1<<63)//48]:
  assert (((n*2+n)<<4)&M)==(n*48)&M
  assert (((n<<4)+2*(n<<4))&M)==(n*48)&M
  assert (((n<<3)+8*(n<<3))&M)==(n*72)&M
  cases+=1
 for x in [0,1,(1<<63)-1,1<<63,(1<<63)+1,M]:
  neg_overflow=x==(1<<63)
  signed=x if x<(1<<63) else x-(1<<64)
  assert neg_overflow == (not -(1<<63)<=-signed<(1<<63)); cases+=1
 for cap in [0,1,4,8,127,(1<<63)//48]:
  for length in [0,cap]:
   for added in [0,1,cap-length,cap-length+1]:
    assert (added>((cap-length)&M))==(length+added>cap); cases+=1
 for a,b in [(0,0),(M,0),(M,1),(M-1,1),(M-1,2),(1<<63,1<<63)]:
  assert (a+b>M)==(((a+b)&M)<a); cases+=1
 result.update(corruption_controls=controls,algebraic_boundary_cases=cases)
 rendered=json.dumps(result,indent=2,sort_keys=True)+'\n'
 if sys.argv[1:]==['--record']:(P/'observations.json').write_text(rendered, encoding="utf-8")
 else:
  assert not sys.argv[1:]
  assert rendered==(P/'observations.json').read_text(encoding="utf-8")
 print('Python',platform.python_version(),'Capstone',capstone.__version__)
 print(f'PASS: {len(BOUNDS)} FDE bounds/hashes; {len(expected)} operand checks; {len(result["appender_direct_cfg"])} CFG edges; memcpy relocation; {len(controls)} semantic corruption rejections; {cases} algebraic boundary cases')
 print('Static only; no target execution, normalization, new comparison windows or gate credit.')
if __name__=='__main__': main()
