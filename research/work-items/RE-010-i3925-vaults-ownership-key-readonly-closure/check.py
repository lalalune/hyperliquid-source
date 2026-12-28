#!/usr/bin/env python3
"""MIT. Prove a closed two-FDE memory-write confinement property, statically."""
import hashlib
import json
import platform
import sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RSP, X86_REG_RDI

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import load_image

HASH, UPDATE = 0x4ef4560, 0x4ecead0
EXTENTS = {HASH: 0x4ef46cb, UPDATE: 0x4ececa7}
SITES = {0x559ac10: [(0x559b7ff,0x559b804,0x50), (0x559bc2b,0x559bc33,0x90), (0x559bd6a,0x559bd72,0x210)],
         0x559e900: [(0x559f4ef,0x559f4f4,0x50), (0x559f93c,0x559f944,0x90), (0x559fa7c,0x559fa84,0x210)]}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def fits(lo, size, bound):
    return size > 0 and 0 <= lo and lo+size <= bound

def witness(i):
    return dict(va=hex(i.address), bytes=i.bytes.hex(), asm=i.mnemonic+' '+i.op_str)

def decode(im, start, patch):
    a,b=im.exact_fde(start)
    raw=bytearray(im.blob[im.offset(a):im.offset(b-1)+1])
    if patch and a <= patch[0] < b:
        at,data=patch
        raw[at-a:at-a+len(data)]=data
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    rows={i.address:i for i in md.disasm(bytes(raw),a)}
    need(sum(i.size for i in rows.values()) == b-a, 'complete FDE decode')
    return rows

def require(rows,at,asm):
    need(rows[at].mnemonic+' '+rows[at].op_str == asm, f'ABI witness {at:#x}')

def cfg(rows,start):
    # Syntactic CFG: both successors, no data-value assumptions.
    todo=[(start,0)]; seen=set(); edges={}; deltas={}
    while todo:
        at,depth=todo.pop()
        if (at,depth) in seen: continue
        need(at in rows, 'CFG stays in FDE')
        need(-0x100 <= depth <= 0, 'bounded downward stack')
        need(at not in deltas or deltas[at] == depth, 'consistent stack at join')
        deltas[at]=depth; seen.add((at,depth)); i=rows[at]
        changed={i.reg_name(r) for r in i.regs_access()[1]}
        if changed & {'rsp','esp','sp','spl'}:
            if i.mnemonic=='push': depth-=8
            elif i.mnemonic=='pop': depth+=8
            elif i.mnemonic in ('sub','add') and i.op_str in ('rsp, 0x48',):
                depth+=(-0x48 if i.mnemonic=='sub' else 0x48)
            else: need(i.mnemonic in ('ret','call'), 'known stack mutation')
        if i.mnemonic=='ret':
            need(depth==0, 'balanced normal return'); nxt=[]
        elif i.group(cs.CS_GRP_JUMP):
            need(i.operands[0].type==X86_OP_IMM,'direct CFG branch')
            nxt=[i.operands[0].imm]
            if i.mnemonic!='jmp': nxt.append(at+i.size)
        else: nxt=[at+i.size]
        edges[at]=nxt
        todo.extend((n,depth) for n in nxt)
    need(set(deltas)==set(rows), 'every decoded instruction is normal-CFG reachable')
    return deltas,edges

def analyze(im, patch=None):
    output=[]
    for start,end in EXTENTS.items():
        need(im.exact_fde(start)==(start,end),'actual FDE extent')
        rows=decode(im,start,patch); depths,edges=cfg(rows,start)
        calls=[i for i in rows.values() if i.mnemonic=='call']
        if start==HASH:
            need(len(calls)==1 and calls[0].address==0x4ef45d4 and
                 calls[0].operands[0].type==X86_OP_IMM and calls[0].operands[0].imm==UPDATE,
                 'closed direct call to update')
            expected={HASH:'sub rsp, 0x48',0x4ef4564:'mov rax, rdx',
                      0x4ef45c9:'mov rdi, rsp',0x4ef45cc:'mov edx, 0x14',
                      0x4ef45d1:'mov rsi, rax',0x4ef46c6:'add rsp, 0x48',0x4ef46ca:'ret '}
            for at,asm in expected.items(): require(rows,at,asm)
            # Key is saved in RAX until the argument move; state setup dominates
            # the sole call because this wrapper has no branches.
            need(not any(i.group(cs.CS_GRP_JUMP) for i in rows.values()), 'straight-line wrapper')
            for i in rows.values():
                names={i.reg_name(r) for r in i.regs_access()[1]}
                if 0x4ef4564 < i.address < 0x4ef45d1:
                    need(not names & {'rax','eax','ax','al','ah'},'key register retained')
                if 0x4ef45c9 < i.address < 0x4ef45d4:
                    need(not names & {'rdi','edi','di','dil'},'local state pointer retained')
            base=X86_REG_RSP
        else:
            need(not calls,'update is leaf')
            base=X86_REG_RDI
            for i in rows.values():
                names={i.reg_name(r) for r in i.regs_access()[1]}
                need(not names & {'rdi','edi','di','dil'},'update state pointer invariant')
            for at,asm in {UPDATE:'push rbx',0x4eceb6f:'pop rbx',0x4eceb70:'ret ',
                           0x4ececa5:'pop rbx',0x4ececa6:'ret '}.items(): require(rows,at,asm)
        writes=[]
        for i in rows.values():
            # Restrict the ISA to observed ordinary instructions, rejecting hidden
            # memory effects such as string ops, enter, interrupts or syscalls.
            need(i.mnemonic in {'sub','mov','movabs','xor','xorps','movups','call','shl','or','add','rol','ret',
                 'push','test','je','cmp','cmovb','jb','jmp','jae','movzx','lea','pop','and','nop'},'allowed explicit-memory ISA')
            for n,o in enumerate(i.operands):
                # Capstone 5 marks this MOVUPS destination as read-only.
                # Independently classify operand-zero writes for the allowed ISA.
                destination_write = n == 0 and i.mnemonic in {"mov","movabs","movups","sub","xor","or","add","rol","shl","and"}
                if o.type != X86_OP_MEM or not (destination_write or o.access & cs.CS_AC_WRITE): continue
                need(o.mem.base==base and not o.mem.index and not o.mem.segment,
                     'writes confined to designated base')
                need(fits(o.mem.disp,o.size,0x48),'write fits 72-byte local state')
                if start==HASH:
                    need(depths[i.address]==-0x48,'wrapper store inside allocated frame')
                writes.append(dict(**witness(i),interval=[o.mem.disp,o.mem.disp+o.size]))
            if i.mnemonic=='push':
                need(start==UPDATE and i.op_str=='rbx' and depths[i.address]==0,'private push')
            if i.mnemonic=='pop': need(start==UPDATE and depths[i.address]==-8,'private pop')
        need(writes,'nonempty write census')
        output.append(dict(fde=[hex(start),hex(end)],sha256=hashlib.sha256(im.blob[im.offset(start):im.offset(end-1)+1]).hexdigest(),
                           instructions=len(rows),writes=writes,calls=[witness(i) for i in calls],
                           branch_edges=[dict(**witness(rows[a]),successors=list(map(hex,v))) for a,v in sorted(edges.items()) if rows[a].group(cs.CS_GRP_JUMP)],
                           stack_depths=sorted(set(depths.values()))))
    sites=[]
    for start,expected in SITES.items():
        rows=decode(im,start,patch)
        found=[i.address for i in rows.values() if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==HASH]
        need(found==[site for _,site,_ in expected],'complete selected caller direct-xref census')
        for setup,site,offset in expected:
            require(rows,setup,f'lea rdx, [rsp + {offset:#x}]')
            need(setup+rows[setup].size==site,'key setup adjacent to call')
            sites.append(dict(caller_fde=list(map(hex,im.exact_fde(start))),key_interval=[offset,offset+20],
                              setup=witness(rows[setup]),call=witness(rows[site])))
    return dict(functions=output,caller_sites=sites)

def main():
    im=load_image(); result=analyze(im)
    controls=[('wrapper write above frame',0x4ef45c4,b'\x41'),
              ('wrapper store through input',0x4ef459e,b'\x22'),
              ('update write through input',0x4ecead2,b'\x56'),
              ('update write beyond state',0x4ececa4,b'\x41'),
              ('update state register clobber',0x4ecead5,b'\x48\x8b\x7f\x40'),
              ('nested call target',0x4ef45d5,b'\xf8'),
              ('state pointer moved to input',0x4ef45cb,b'\xd7'),
              ('input width',0x4ef45cd,b'\x15'),
              ('saved key clobber',0x4ef4566,b'\xd8'),
              ('unbalanced update return',0x4ececa5,b'\x90'),
              ('CFG leaves FDE',0x4eceadd,b'\x7f'),
              ('first creator setup',0x559b803,b'\x58'),
              ('second creator setup',0x559f4f3,b'\x58'),
              ('retained creator setup',0x559bd6e,b'\x18')]
    controls.append(("SIMD store through input",0x4ef45be,bytes.fromhex("22")))
    caught=[]
    for label,at,data in controls:
        need(im.blob[im.offset(at):im.offset(at)+len(data)]!=data,'mutant differs')
        try: analyze(im,(at,data))
        except (ValueError,KeyError) as e: caught.append(dict(label=label,va=hex(at),replacement=data.hex(),rejection=str(e)))
        else: raise ValueError('escaped control '+label)
    for lo,size,expected in [(0,72,True),(64,8,True),(65,8,False),(-1,8,False),(72,1,False),(0,0,False)]:
        need(fits(lo,size,72)==expected,'interval boundary control')
    result.update(target_sha256=hashlib.sha256(im.blob).hexdigest(),controls=caught,
                  boundary_controls=6,tools=dict(python=platform.python_version(),capstone=cs.__version__),
                  parser_sha256={n:hashlib.sha256((ROOT/'tools'/n).read_bytes()).hexdigest() for n in ['x86_115.py','elf_index.py','fde_extents.py']})
    if '--write' in sys.argv: (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:
        saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8")); saved.pop('tools')
        compare=dict(result); compare.pop('tools'); need(saved==compare,'saved observations reproduce')
    print('PASS: 2 complete FDEs; 6 direct creation xrefs; closed local-only write graph; 15 byte controls; 6 interval controls')
    print('No target execution, hash-value comparison, authorization claim or gate change.')

if __name__=='__main__': main()
