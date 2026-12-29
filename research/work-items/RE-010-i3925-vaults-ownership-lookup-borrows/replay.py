#!/usr/bin/env python3
"""MIT. Static-only normal lookup memory effects and creation borrow witnesses."""
import hashlib
import json
import platform
import sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import load_image

START, END = 0x4eff000, 0x4eff13c
SITES = {
    0x559ac10: [(0x559b835,0x559b843,0x240),(0x559bc66,0x559bc74,0x100),(0x559bd9c,0x559bdaa,0x100)],
    0x559e900: [(0x559f525,0x559f533,0x268),(0x559f977,0x559f985,0x1d0),(0x559faae,0x559fabc,0x1d0)],
}
BOUNDARIES = {0x4eff0f6:0x64df520,0x4eff119:0x64df520,0x4eff129:0x64df620,0x4eff136:0x64df520}
# Exact input loads establish the borrowed descriptor, key and table read widths.
ABI = {
    0x4eff00b:'mov rcx, qword ptr [rdi]',
    0x4eff00e:'mov r8, qword ptr [rdi + 8]',
    0x4eff024:'mov rax, qword ptr [rdx + 0x10]',
    0x4eff028:'mov r9, qword ptr [rdx]',
    0x4eff02b:'mov rdx, qword ptr [rdx + 8]',
    0x4eff07b:'cmp rdi, rax',
    0x4eff07e:'jae 0x4eff11f',
    0x4eff08b:'lea rdi, [rdi + rdi*2]',
    0x4eff08f:'shl rdi, 5',
    0x4eff093:'movdqu xmm3, xmmword ptr [r9]',
    0x4eff098:'movdqu xmm4, xmmword ptr [rdx + rdi + 0x48]',
    0x4eff0a2:'movd xmm3, dword ptr [r9 + 0x10]',
    0x4eff0a8:'movd xmm5, dword ptr [rdx + rdi + 0x58]',
    0x4eff0ba:'cmp edi, 0xffff',
    0x4eff0c0:'jne 0x4eff050',
    0x4eff0fc:'shl rbx, 3',0x4eff100:'sub rcx, rbx',
    0x4eff103:'xor eax, eax',0x4eff105:'test r11w, r11w',
    0x4eff109:'cmovne rax, rcx',
}

def need(ok, why):
    if not ok: raise ValueError(why)

def asm(i): return i.mnemonic+' '+i.op_str

def witness(i): return {'va':hex(i.address),'bytes':i.bytes.hex(),'asm':asm(i)}

def decode(im, start, patch):
    a,b = im.exact_fde(start)
    raw=bytearray(im.blob[im.offset(a):im.offset(b-1)+1])
    if patch and a <= patch[0] < b:
        at,data=patch
        need(at+len(data)<=b,'patch extent')
        raw[at-a:at-a+len(data)]=data
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    rows={i.address:i for i in md.disasm(bytes(raw),a)}
    need(sum(i.size for i in rows.values())==b-a,'complete FDE decode')
    return rows

def analyze(im,patch=None):
    need(im.exact_fde(START)==(START,END),'lookup FDE boundary')
    rows=decode(im,START,patch)
    allowed={'push','pop','mov','shr','movd','punpcklbw','pshuflw','pshufd','xor',
             'pcmpeqd','and','movdqu','movdqa','pcmpeqb','pmovmskb','nop','test',
             'je','tzcnt','add','jb','lea','sub','cmp','jae','shl','pand','jne',
             'jmp','call','cmovne','ret'}
    # Destination-zero check supplements Capstone's access flags (notably SIMD).
    readonly={'cmp','test','nop','lea','call'}
    for i in rows.values():
        need(i.mnemonic in allowed,'known explicit-memory ISA')
        for n,o in enumerate(i.operands):
            if o.type==X86_OP_MEM:
                need(not (o.access & cs.CS_AC_WRITE),'no explicit memory writes')
                need(n!=0 or i.mnemonic in readonly,'no memory destination')
        written={i.reg_name(r) for r in i.regs_access()[1]}
        need(not written & {'rsp','esp','sp','spl'} or i.mnemonic in {'push','pop','call','ret'},'no arbitrary stack changes')
        if i.mnemonic in {'push','pop'}:
            need(i.op_str in {'rbp','r14','rbx'},'register-only private stack operations')
    for at,s in ABI.items(): need(asm(rows[at])==s,f'borrow/return witness {at:#x}')
    calls={i.address:i for i in rows.values() if i.mnemonic=='call'}
    need(set(calls)==set(BOUNDARIES),'all four external boundaries retained')
    boundaries=[]
    for at,slot in BOUNDARIES.items():
        i=calls[at]; o=i.operands[0]
        need(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP and i.address+i.size+o.mem.disp==slot,'external boundary slot')
        target={0x64df520:0x1681da0,0x64df620:0x1680cbf}[slot]
        need(im.relative()[slot]==target,'boundary RELATIVE relocation')
        boundaries.append(dict(**witness(i),slot=hex(slot),target=hex(target)))
    # Explore both sides of all conditions, with calls as explicit proof cut points.
    # This proves any entry-to-return path that invokes no external boundary.
    todo=[(START,())]; seen={}; branches=[]; returns=[]
    while todo:
        at,stack=todo.pop()
        need(at in rows,'CFG target is decoded instruction in FDE')
        if at in seen:
            need(seen[at]==stack,'consistent stack at join'); continue
        seen[at]=stack; i=rows[at]
        if i.mnemonic=='push': stack=stack+(i.op_str,)
        if i.mnemonic=='pop':
            need(stack and stack[-1]==i.op_str,'balanced matching pop'); stack=stack[:-1]
        if i.mnemonic=='call': continue
        if i.mnemonic=='ret':
            need(not stack,'balanced return'); returns.append(at); continue
        if i.group(cs.CS_GRP_JUMP):
            need(i.operands[0].type==X86_OP_IMM,'direct CFG jump')
            successors=[i.operands[0].imm]
            if i.mnemonic!='jmp': successors.append(at+i.size)
            branches.append(dict(**witness(i),successors=list(map(hex,successors))))
        else: successors=[at+i.size]
        todo.extend((dest,stack) for dest in successors)
    need(returns==[0x4eff111],'single balanced normal return')
    need(set(BOUNDARIES)<=set(seen),'all external boundary sites reachable syntactically')
    unreachable=[i for at,i in rows.items() if at not in seen]
    need(all(i.mnemonic=='nop' for i in unreachable),'unvisited bytes only padding')
    sites=[]
    for caller,expected in SITES.items():
        cr=decode(im,caller,patch)
        found=[i.address for i in cr.values() if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==START]
        need(found==[site for _,site,_ in expected],'full caller direct xref census')
        for setup,site,offset in expected:
            need(asm(cr[setup])==f'lea rdx, [rsp + {offset:#x}]','caller descriptor setup')
            between=[i for at,i in cr.items() if setup<at<site]
            need(len(between)==2,'two setup-to-call instructions')
            need(asm(between[0])=='mov rdi, r14','table pointer argument')
            need(asm(between[1]) in {'mov rsi, rax','mov rsi, rbx'},'hash argument')
            need(setup+cr[setup].size==between[0].address and between[-1].address+between[-1].size==site,'contiguous argument setup')
            sites.append({'caller_fde':list(map(hex,im.exact_fde(caller))),
                          'descriptor_interval':[offset,offset+24],
                          'instructions':[witness(cr[setup]),*[witness(i) for i in between],witness(cr[site])]})
    return {'fde':[hex(START),hex(END)],'body_sha256':hashlib.sha256(im.blob[im.offset(START):im.offset(END-1)+1]).hexdigest(),
            'decoded_instructions':len(rows),'reachable_instructions':len(seen),
            'padding':[witness(i) for i in unreachable],
            'max_private_stack_bytes':max(len(v)*8 for v in seen.values()),
            'explicit_stores':0,'returns':list(map(hex,returns)),
            'borrow_and_return_witnesses':[witness(rows[a]) for a in ABI],
            'branches':sorted(branches,key=lambda x:int(x['va'],16)),
            'external_boundaries':boundaries,'creation_sites':sites}

def main():
    im=load_image(); result=analyze(im)
    controls=[
        ('descriptor read becomes store',0x4eff024,bytes.fromhex('48894210')),
        ('key SIMD read becomes store',0x4eff093,bytes.fromhex('f3410f7f19')),
        ('implicit string store',START,bytes.fromhex('aa')),
        ('wrong saved-register restoration',0x4eff10d,bytes.fromhex('5d')),
        ('key trailing read offset past boundary',0x4eff0a7,bytes.fromhex('11')),
        ('key trailing read overlaps prefix',0x4eff0a7,bytes.fromhex('0f')),
        ('descriptor count offset beyond descriptor',0x4eff027,bytes.fromhex('18')),
        ('descriptor count overlaps pointer',0x4eff027,bytes.fromhex('08')),
        ('row scale',0x4eff092,bytes.fromhex('04')),
        ('count boundary condition',0x4eff07f,bytes.fromhex('87')),
        ('return low-mask width',0x4eff108,bytes.fromhex('d3')),
        ('CFG target inside instruction',0x4eff0c3,bytes.fromhex('39')),
        ('external call target',0x4eff0f8,bytes.fromhex('25')),
    ]
    for caller,sites in SITES.items():
        for setup,site,offset in sites:
            controls.append((f'descriptor setup {setup:#x}',setup+4,bytes([(offset+1)&255])))
    rejected=[]
    for label,at,data in controls:
        need(im.blob[im.offset(at):im.offset(at)+len(data)]!=data,'control changes bytes')
        try: analyze(im,(at,data))
        except (ValueError,KeyError) as e: rejected.append({'label':label,'va':hex(at),'replacement':data.hex(),'rejection':str(e)})
        else: raise ValueError('escaped corruption control: '+label)
    result.update(target_sha256=hashlib.sha256(im.blob).hexdigest(),controls=rejected,
        parser_sha256={n:hashlib.sha256((ROOT/'tools'/n).read_bytes()).hexdigest() for n in ['x86_115.py','elf_index.py','fde_extents.py']})
    if '--record' in sys.argv: (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: need(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'recorded observations reproduce')
    print(f'PASS: complete 316-byte lookup FDE; {result["decoded_instructions"]} instructions; 6 creation borrow sites; zero explicit stores; balanced 24-byte private stack')
    print(f'PASS: {len(rejected)} corruption controls; four external calls explicitly excluded from memory-effect closure')
    print(f'Python {platform.python_version()}; Capstone {cs.__version__}; static/offline; no target execution')

if __name__=='__main__': main()
