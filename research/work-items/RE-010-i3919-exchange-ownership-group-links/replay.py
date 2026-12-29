#!/usr/bin/env python3
"""MIT. Offline static evidence; never runs or emulates captured code."""
import hashlib, json, re, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Independently transcribed semantic anchors, not generated expectations.
FACTS='''5562394 lea rbx, [r15 + 0x48]
5562398 mov qword ptr [rsp + 0x358], rbx
55623a0 cmp qword ptr [r15], 2
55623a4 jne 0x5562daf
5562daf mov qword ptr [rsp + 0x40], rdx
5562dd2 mov rax, qword ptr [r15 + 0x28]
5562dd6 mov qword ptr [rsp + 0x168], rax
5563018 call 0x55f7090
556301d cmp word ptr [rsp + 0x1c0], 0x1a2
556302c jne 0x55637e5
5563032 mov rax, qword ptr [rsp + 0x218]
556303a mov qword ptr [rsp + 0x3c0], rax
5563062 movups xmm2, xmmword ptr [rsp + 0x1e8]
556306a movups xmm3, xmmword ptr [rsp + 0x1f8]
5563072 movaps xmmword ptr [rsp + 0x3a0], xmm3
556307a movaps xmmword ptr [rsp + 0x390], xmm2
556314e movzx eax, byte ptr [rsp + 0x3c1]
5563156 mov byte ptr [rsp + 0x1a0], al
556315d mov qword ptr [rsp + 0x60], 0
5563166 mov qword ptr [rsp + 0x68], 8
556316f mov qword ptr [rsp + 0x70], 0
5563178 cmp qword ptr [rsp + 0x20], 1
556317e jne 0x5563a12
55631a7 mov rdi, qword ptr [rsp + 0x168]
55631af mov rsi, qword ptr [rsp + 0x18]
55631b4 call 0x5aedf90
55631c3 mov rbx, rax
55631c6 cmp qword ptr [rsp + 0x70], 2
55631cc jne 0x5563203
55631ce mov rax, qword ptr [rsp + 0x68]
55631d3 mov rdx, qword ptr [rax]
55631d6 mov rcx, qword ptr [rax + 8]
55631da mov rsi, qword ptr [rsp]
55631de mov eax, dword ptr [rsi + 0x10]
55631e1 mov dword ptr [rsp + 0x90], eax
55631e8 movups xmm0, xmmword ptr [rsi]
55631eb movaps xmmword ptr [rsp + 0x80], xmm0
55631f3 lea rsi, [rsp + 0x80]
55631fb mov rdi, rbx
55631fe call 0x58e48e0
5563203 cmp byte ptr [rsp + 0x1a0], 0
556320b je 0x5563d9b
5563211 mov rdx, qword ptr [rsp + 0x3a8]
5563219 mov rax, qword ptr [rsp + 0x70]
556321e mov qword ptr [rsp + 0x90], rax
5563226 movups xmm0, xmmword ptr [rsp + 0x60]
556322b movaps xmmword ptr [rsp + 0x80], xmm0
5563233 lea rcx, [rsp + 0x80]
556323b mov rdi, rbx
556323e mov rsi, qword ptr [rsp]
5563242 call 0x58edb20
556325b jmp 0x5563dca
5563a1a movzx eax, byte ptr [rsp + 0x1a0]
5563a22 xor al, 3
5563a24 mov byte ptr [rsp + 0x290], al
5563a98 add rbx, 0x48
5563a9c cmp rbx, qword ptr [rsp + 0x40]
5563aa1 je 0x5563184
5563aa7 cmp qword ptr [rbx], 2
5563aab je 0x5563184
5563c85 lea rdi, [rsp + 0x1c0]
5563c8d mov rsi, qword ptr [rsp + 0x18]
5563c92 lea rdx, [rsp + 0x80]
5563c9a call 0x55f7090
5563c9f cmp word ptr [rsp + 0x1c0], 0x1a2
5563ca9 jne 0x5563d03
5563cab mov r12, qword ptr [rsp + 0x200]
5563cb3 mov r15, qword ptr [rsp + 0x70]
5563cb8 cmp r15, qword ptr [rsp + 0x60]
5563cbd jne 0x5563cca
5563cbf lea rdi, [rsp + 0x60]
5563cca mov rax, qword ptr [rsp + 0x68]
5563ccf mov qword ptr [rax + r15*8], r12
5563cd3 inc r15
5563cd6 mov qword ptr [rsp + 0x70], r15
5563cdb lea rdi, [rsp + 0x1c8]
5563ce3 call 0x5622a70
5563ce8 movzx eax, byte ptr [rsp + 0x290]
5563cf0 mov byte ptr [rsp + 0x2a8], al
5563cf7 mov word ptr [rsp + 0x2a0], 0x1a2
5563d01 jmp 0x5563d73
5563d7b mov r15, qword ptr [rsp + 0x58]
5563d80 cmp r15, qword ptr [rsp + 0x48]
5563d85 jne 0x5563a2d
5563d96 jmp 0x5563a2d
5563a90 inc r15
5563a93 mov qword ptr [rsp + 0x58], r15
5563daf mov rsi, qword ptr [rsp + 0x60]
5563db4 test rsi, rsi
5563db7 je 0x5563dca
5563db9 mov rdi, qword ptr [rsp + 0x68]
5563dbe shl rsi, 3
5563dc2 xor edx, edx
5563dca lea rdi, [rsp + 0x370]
5563dd2 call 0x5622a70'''
F={int(a,16):v for a,v in (line.split(' ',1) for line in FACTS.splitlines())}
W=[(0x5562394,0x55623aa),(0x5562daf,0x5562dde),(0x5563018,0x5563092),(0x556314e,0x5563260),(0x5563a12,0x5563a2d),(0x5563a90,0x5563ab1),(0x5563c85,0x5563d03),(0x5563d73,0x5563dd7)]
def require(ok,label):
 if not ok: raise AssertionError(label)
def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(hashlib.sha256(data).hexdigest()==PIN,'target digest')
 ss=sections(data);_,fs=eh_frame_records(data,ss)
 def get(a,n):
  s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
  o=s['offset']+a-s['address'];return data[o:o+n]
 dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);dec.detail=True
 rs=next(s for s in ss if s['name']=='.rela.dyn')
 rel={a:(i,v) for a,i,v in struct.iter_unpack('<QQq',data[rs['offset']:rs['offset']+rs['size']])}
 out={'target_sha256':PIN,'capstone':capstone.__version__,'profiles':[]}
 for delta in (0,0x3730):
  start=0x5561980+delta;f=next(f for f in fs if f['start']==start)
  require(f['end']==0x55650a3+delta,'extent')
  rows=list(dec.disasm(get(start,f['end']-start),start));rr={r.address:r for r in rows}
  require(sum(r.size for r in rows)==f['end']-start,'complete FDE decode')
  def translated(w):
   w=re.sub(r'0x556[0-9a-f]+',lambda m:hex(int(m[0],16)+delta),w)
   if delta:w=w.replace('0x55f7090','0x55f7e00').replace('0x5aedf90','0x5aee050')
   return w
  facts={a+delta:translated(w) for a,w in F.items()}
  def anchors(getter):
   for a,w in facts.items():
    r=next(dec.disasm(getter(a,15),a,count=1),None)
    require(r is not None and r.mnemonic+' '+r.op_str==w,f'anchor {a:#x}: {w}')
  anchors(get);corruptions=[]
  for a in facts:
   at=a+rr[a].size-1
   def mutated(x,n):
    b=bytearray(get(x,n))
    if x<=at<x+n:b[at-x]^=1
    return bytes(b)
   try:anchors(mutated)
   except AssertionError:corruptions.append(hex(at))
   else:raise AssertionError(f'undetected mutation {at:#x}')
  graph={}
  for r in rows:
   if r.mnemonic in ('ret','ud2','int3'):e=[]
   elif r.mnemonic.startswith('j'):
    e=[r.operands[0].imm] if r.operands[0].type==X86_OP_IMM else []
    if r.mnemonic!='jmp':e.append(r.address+r.size)
   else:e=[r.address+r.size]
   graph[r.address]=e
  def path(a,b,choices={}):
   a+=delta;b+=delta;choices={x+delta:y+delta for x,y in choices.items()};seq=[]
   while a!=b:
    require(len(seq)<200,'bounded path');seq.append(a);e=graph[a];require(bool(e),'terminal')
    a=choices.get(a,e[-1]);require(a in e,'edge')
   return [hex(x) for x in seq+[b]]
  paths={
   'success_append_spare':path(0x5563c9f,0x5563d73,{0x5563cbd:0x5563cca}),
   'success_append_grow':path(0x5563c9f,0x5563d73),
   'error_no_append':path(0x5563c9f,0x5563d73,{0x5563ca9:0x5563d03}),
   'continue_after_result':path(0x5563d73,0x5563aa7,{0x5563d85:0x5563a2d}),
   'end_pointer':path(0x5563a98,0x5563184,{0x5563aa1:0x5563184}),
   'sentinel':path(0x5563aa7,0x5563184,{0x5563aab:0x5563184}),
   'pair_before_disabled_parent':path(0x55631c6,0x5563d9b,{0x556320b:0x5563d9b}),
   'nonpair_enabled_parent':path(0x55631c6,0x5563247,{0x55631cc:0x5563203}),
   'pair_enabled_parent':path(0x55631c6,0x5563247),
   'local_release_allocated':path(0x5563daf,0x5563dca),
   'local_release_empty':path(0x5563daf,0x5563dca,{0x5563db7:0x5563dca}),
   'consumed_skip_local_release':path(0x5563247,0x5563dca),
  }
  require(hex(0x5563ccf+delta) not in paths['error_no_append'],'error does not collect')
  require(hex(0x5563dc4+delta) not in paths['consumed_skip_local_release'],'consumer avoids local free')
  require(hex(0x55631fe+delta) in paths['pair_before_disabled_parent'],'pair precedes flag')
  bindings=[]
  for a,slot,target in [(0x5563cc4,0x64e5048,0x43bbcd0),(0x5563dc4,0x64df4a0,0x635de30),(0x55631a1,0x64df4a0,0x635de30)]:
   r=rr[a+delta];o=r.operands[0]
   require(r.mnemonic=='call' and o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP and r.address+r.size+o.mem.disp==slot,'slot')
   require(rel[slot]==(8,target),'relocation');bindings.append([hex(a+delta),hex(slot),hex(target)])
  windows=[]
  for lo,hi in W:
   lo+=delta;hi+=delta;part=[r for r in rows if lo<=r.address<hi]
   require(part[0].address==lo and part[-1].address+part[-1].size==hi,'window bounds')
   windows.append({'start':hex(lo),'end':hex(hi),'rows':[[hex(r.address),r.bytes.hex(),r.mnemonic+' '+r.op_str] for r in part]})
  # Branch-immediate boundary controls, not target execution or emulation.
  constants=[rr[a+delta].operands[-1].imm for a in (0x5563c9f,0x55631c6,0x5563203)]
  require(constants==[0x1a2,2,0],'predicate constants')
  boundaries={'success_tags':[[x,x==constants[0]] for x in (0,1,0x1a1,0x1a2,0x1a3,0xffff)],'pair_lengths':[[x,x==constants[1]] for x in (0,1,2,3,4)],'parent_bytes':[[x,x!=constants[2]] for x in (0,1,2,3,128,255)]}
  out['profiles'].append({'fde':{**{k:hex(f[k]) for k in ('start','end','fde','cie','lsda')},'sha256':hashlib.sha256(get(start,f['end']-start)).hexdigest()},'windows':windows,'paths':paths,'bindings':bindings,'boundaries':boundaries,'anchor_count':len(facts),'corruptions_rejected':corruptions})
 if '--write' in sys.argv:(HERE/'observations.json').write_text(json.dumps(out,indent=1)+'\n', encoding="utf-8")
 else:require(out==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'record replay')
 print(json.dumps({'target':PIN,'profiles':len(out['profiles']),'FDE_bytes_each':14115,'selected_bytes_total':2*sum(b-a for a,b in W),'anchors_each':len(F),'rejected_mutations':sum(len(p['corruptions_rejected']) for p in out['profiles']),'CFG_paths':sum(len(p['paths']) for p in out['profiles']),'result':'PASS; static ownership evidence, no implementation identity'},indent=2))
if __name__=='__main__':main()
