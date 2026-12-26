"""Facts of the 54 bodies read from the target only: own-code strings, the guarded index behind each Location, callees, masked-equal groups."""
import sys, struct, hashlib, re
sys.dont_write_bytecode=True
from sel import *
import capstone; from capstone import x86
from elf_min import B, offset
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
def ins(a): return list(md.disasm(B[offset(a):offset(a)+END[a]-a],a))
def rip(i):
    for o in i.operands:
        if o.type==x86.X86_OP_MEM and o.mem.base==x86.X86_REG_RIP: return i.address+i.size+o.mem.disp
def masked(a):
    b=bytearray(B[offset(a):offset(a)+END[a]-a])
    for i in ins(a):
        if i.disp_size==4 and rip(i) is not None: k=i.address-a+i.disp_offset; b[k:k+4]=bytes(4)
        if (i.mnemonic=='call' or i.mnemonic[0]=='j') and i.imm_size==4: k=i.address-a+i.imm_offset; b[k:k+4]=bytes(4)
    return hashlib.sha256(b).hexdigest()[:12]
def name(c):
    if c in reg: w=reg[c]; return f"{w['component']}{'/'+str(w['dependency']) if w['dependency'] else ''}: {w['label'][:110]}"
    return 'open' if c in END else 'not an FDE start'
def strings(I):
    out=[]
    for k,i in enumerate(I):
        t=rip(i)
        if t is None or i.mnemonic not in('lea','movups','movaps','movdqu','movdqa','mov','movabs') : continue
        if t in LOC: continue
        o=offset(t)
        if not o: continue
        n=48
        m=re.match(rb'[ -~]{4,90}',B[o:o+90])
        if m: out.append((hex(i.address),i.mnemonic,m.group().decode()))
    for i in I:                       # inline text immediates
        if i.mnemonic in('movabs','mov') and len(i.operands)==2 and i.operands[1].type==x86.X86_OP_IMM:
            v=i.operands[1].imm&(2**64-1); s=v.to_bytes(8,'little').rstrip(b'\0')
            if len(s)>=4 and re.fullmatch(rb'[ -~]+',s): out.append((hex(i.address),'imm',s.decode()))
    return out
def guards(I):
    """for each registry Location load: the bounds check that branches to it and the vector it indexes"""
    out=[]; pos={i.address:k for k,i in enumerate(I)}
    for k,i in enumerate(I):
        t=rip(i)
        if t not in LOC or 'dex_registry' not in LOC[t][0]: continue
        call=next((j for j in I[k:k+4] if j.mnemonic=='call'),None)
        # start of the cold block: after the previous unconditional end
        s=k
        while s>0 and I[s-1].mnemonic not in('call','jmp','ret','ud2') and k-s<6: s-=1
        srcs=[j for j in I if j.mnemonic[0]=='j' and j.operands and j.operands[0].type==x86.X86_OP_IMM and I[s].address<=j.operands[0].imm<=i.address]
        g=[]
        for j in srcs:
            q=pos[j.address]; g.append(' ; '.join(f'{x.mnemonic} {x.op_str}' for x in I[max(0,q-3):q+7]))
        out.append((hex(i.address),LOC[t],hex(call.operands[0].imm) if call and call.operands[0].type==x86.X86_OP_IMM else (call and call.op_str),g))
    return out
REL={}
_r=next(r for r in __import__('elf_min')._R if r[1]==4 and r[5]==max(x[5] for x in __import__("elf_min")._R if x[1]==4))
for _va,_i,_v in struct.iter_unpack('<QQq',B[_r[4]:_r[4]+_r[5]]):
    if _i==8: REL[_va]=_v
def target(i):
    if i.mnemonic not in('call','jmp') : return None
    o=i.operands[0]
    if o.type==x86.X86_OP_IMM: return o.imm
    t=rip(i); return REL.get(t) if t else None
def slotcall(i): return rip(i) if i.mnemonic=='call' and rip(i) and rip(i) not in REL else None
def dump(a):
    I=ins(a); print('=====',hex(a),END[a]-a,reg.get(a,{}).get('component','open'),'| callers',[(hex(c),name(c)[:90]) for c in sorted({c for c,_ in callers.get(a,()) if c})][:8],'slots',[hex(s) for s in slots.get(a,())])
    print(' entry:',' ; '.join(f'{i.mnemonic} {i.op_str}' for i in I[:26]))
    seen=set()
    for s in strings(I):
        if s[2] not in seen: seen.add(s[2]); print('  str',s[0],s[1],repr(s[2][:90]))
    for i in I:
        t=rip(i)
        if t in REL and i.mnemonic in('lea','mov'):
            p=REL[t]; o=offset(p); q=offset(t)
            n=struct.unpack_from('<Q',B,q+8)[0] if q else 0
            if t not in LOC and o and 0<n<200 and re.fullmatch(rb'[ -~\n]+',B[o:o+n]): print('  &str',hex(i.address),repr(B[o:o+n].decode()))
    cs=collections.OrderedDict()
    for i in I:
        t=target(i)
        if t and not a<=t<END[a]: cs[t]=cs.get(t,0)+1
        if slotcall(i): cs[('slot',slotcall(i))]=1
    for t,n in cs.items(): print('  ->',hex(t) if type(t)==int else ('slot '+hex(t[1])),'x%d'%n,name(t) if type(t)==int else '')
    for g in guards(I): print('  G',g[0],g[1][1:],'|',' || '.join(g[3]))
