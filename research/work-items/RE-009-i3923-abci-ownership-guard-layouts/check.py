#!/usr/bin/env python3
"""MIT. Static field-ownership proof; never executes the captured ELF."""
import hashlib
import io
import json
from pathlib import Path
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KEYS = ('funding_distribute_guard', 'funding_update_guard',
        'cancel_aggressive_orders_at_open_interest_cap_guard',
        'book_empty_user_states_pruning_guard', 'begin_block_logic_guard',
        'hip3_stale_mark_px_guard')
OFFSETS = (0x2638, 0x2648, 0x2658, 0x2668, 0x2678, 0x26b8)
ROOTS = ((0x3c13960, 7009, 'r15', 0x3d35370, 0x4229ed0, 0x41c6110),
         (0x2c6bee0, 2336, 'r14', 0x2ce8ce0, 0x2c7dd90, 0x25e8750))

def require(ok, why):
    if not ok:
        raise ValueError(why)

def main():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(data))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def read(a, n):
        for s in segments:
            if s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']:
                o = s['p_offset']+a-s['p_vaddr']
                return data[o:o+n]
        raise ValueError('unmapped read '+hex(a))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def decode(a, n):
        ins = list(md.disasm(read(a,n),a))
        require(sum(i.size for i in ins)==n, 'complete decode '+hex(a))
        return ins
    def dest(i):
        return i.operands[0].imm if i.operands[0].type == X86_OP_IMM else None
    def line(i):
        return f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()
    _, records = eh_frame_records(data)
    fdes = {f['start']:(f['end']-f['start'],f['fde']) for f in records}
    evidence = {}
    def record(ins):
        evidence.update({i.address:line(i) for i in ins})
    def exact(a, n, text):
        ins=decode(a,n)
        require('; '.join(i.mnemonic+' '+i.op_str for i in ins)==text, 'anchor '+hex(a))
        record(ins)
    exact(0x3c13971,3,'mov r15, rsi')
    exact(0x3c139da,3,'mov r15, qword ptr [r15]')
    exact(0x2c6beee,3,'mov r14, rsi')
    exact(0x22ebe2d,3,'mov r15, qword ptr [r15]')
    exact(0x422ee7f,8,'mov rsi, r12; call 0x3c13960')
    exact(0x22ebe51,14,'mov rdi, rsp; mov rsi, r15; mov rdx, r14; call 0x2c6bee0')
    rows=[]
    mutation_sites=[]
    for idx,(root,size,base,wrapper,guard,write_str) in enumerate(ROOTS):
        require(fdes[root][0]==size, 'root FDE boundary')
        ins=decode(root,size)
        # The value base survives all selected calls (SysV callee-saved).
        base_writes=[]
        for i in ins:
            _,writes=i.regs_access()
            if i.mnemonic!='pop' and base in [i.reg_name(r) for r in writes] and i.address <= (0x3c15226 if idx==0 else 0x2c6c5c7):
                base_writes.append((i.address,i.mnemonic,i.op_str))
        expected=[(0x3c13971,'mov','r15, rsi'),(0x3c139da,'mov','r15, qword ptr [r15]')] if idx==0 else [(0x2c6beee,'mov','r14, rsi')]
        require(base_writes==expected,'base provenance '+repr(base_writes))
        found={}
        for k,i in enumerate(ins):
            if i.mnemonic!='lea' or i.operands[-1].type!=X86_OP_MEM or i.operands[-1].mem.base!=X86_REG_RIP:
                continue
            a=i.address+i.size+i.operands[-1].mem.disp
            lengths=[j.operands[1].imm for j in ins[k+1:k+5] if j.mnemonic=='mov' and j.op_str.startswith(('edx,','ecx,')) and j.operands[1].type==X86_OP_IMM]
            if not lengths or lengths[0]>100: continue
            key=read(a,lengths[0]).decode('ascii',errors='replace')
            if key not in KEYS: continue
            require(key not in found,'duplicate key')
            calls=[(p,j) for p,j in enumerate(ins[k:k+16],k) if j.mnemonic=='call']
            p,call=calls[1] if key==KEYS[0] else calls[0]
            require(dest(call)==(guard if key==KEYS[0] else wrapper),'value target')
            arg='rsi' if key==KEYS[0] else 'r8'
            candidates=[j for j in ins[max(0,k-1):p] if j.mnemonic=='lea' and j.op_str.startswith(arg+', ['+base+' + ')]
            require(len(candidates)==1,'field address')
            lea=candidates[0]; offset=lea.operands[1].mem.disp
            expected_offset=OFFSETS[KEYS.index(key)]+idx*0x1b20
            require(offset==expected_offset,'field offset')
            record(ins[max(0,k-2):p+4])
            mutation_sites.extend([('field-offset',lea.address+lea.disp_offset),('key-address',i.address+i.disp_offset),('callee',call.address+call.imm_offset)])
            found[key]=dict(key=key,key_va=hex(a),offset=hex(offset),address_instruction=hex(lea.address),callsite=hex(call.address),callee=hex(dest(call)))
        require(set(found)==set(KEYS),'all six fields')
        # Both wrappers pass the saved r8 field pointer unchanged to the guard writer.
        require(fdes[wrapper][0]==86,'wrapper FDE')
        wi=decode(wrapper,86); record(wi)
        require([(j.mnemonic,dest(j)) for j in wi if j.mnemonic in ('call','jmp')]==[('call',write_str),('jmp',guard)],'wrapper destinations')
        for text in ('mov rbx, r8','mov rsi, rbx','mov rdx, r14','cmp byte ptr [rsi + 0xb], 0','cmp rax, 2'):
            require(any(j.mnemonic+' '+j.op_str==text for j in wi),'wrapper forwarding '+text)
        require(any(j.mnemonic=='je' and dest(j)==wrapper+0x2b for j in wi),'positional route')
        require(any(j.mnemonic=='jne' and dest(j)==wrapper+0x3b for j in wi),'key failure route')
        require(fdes[guard][0]==271,'guard FDE')
        gi=decode(guard,271)
        # Corroborate value access order; wire codec equivalence belongs to prior packet.
        loads=[j for j in gi if j.mnemonic=='mov' and j.op_str in ('r12, qword ptr [r15 + 8]','rdx, qword ptr [r15]')]
        require([j.op_str for j in loads]==['r12, qword ptr [r15 + 8]','rdx, qword ptr [r15]'],'guard value loads')
        record(loads)
        rows.append(dict(root=hex(root),fields=[found[k] for k in KEYS]))
    # Controls: these two named fields have identical offsets, disproving a global rebase.
    anchors=((0x3c14c8d,0x3d32ba0,0x2c6c116,0x2ce7060,0xba0,'bridge2'),
             (0x3c14cd1,0x3d30d90,0x2c6c14e,0x2cea160,0xd88,'c_staking'))
    for a,child,b,twin,offset,key in anchors:
        for addr,base,target in ((a,'r15',child),(b,'r14',twin)):
            window=list(md.disasm(read(addr,24),addr))
            require(window[0].op_str==f'rdx, [{base} + {offset:#x}]','nonshifted offset')
            call=next(i for i in window if i.mnemonic=='call')
            require(dest(call)==target,'nonshifted callee')
            record([j for j in window if j.address<=call.address])
            ci=decode(target,fdes[target][0]);
            lea=next(j for j in ci if j.mnemonic=='lea' and j.operands[-1].type==X86_OP_MEM and j.operands[-1].mem.base==X86_REG_RIP)
            ka=lea.address+lea.size+lea.operands[-1].mem.disp
            require(read(ka,len(key))==key.encode(),'nonshifted key')
            pos=ci.index(lea); length=next(j for j in ci[pos+1:] if j.mnemonic=='mov' and j.op_str.startswith('edx, '))
            require(length.operands[1].imm==len(key),'nonshifted key length');record(ci[pos:ci.index(length)+1])
    # Exact evidence comparison catches independently corrupted offsets, key pointers and calls.
    raw='\n'.join(evidence[k] for k in sorted(evidence))+'\n'
    controls={}
    for kind,a in mutation_sites:
        owner=next(k for k in evidence if k<=a<k+len(evidence[k].split('\t')[1])//2)
        original=read(owner,len(evidence[owner].split('\t')[1])//2)
        changed=bytearray(original);changed[a-owner]^=1
        decoded=list(md.disasm(changed,owner))
        require(len(decoded)==1,'mutated instruction still decodes')
        old=list(md.disasm(original,owner))[0]; new=decoded[0]
        if kind=='field-offset':
            require(new.operands[1].mem.disp!=old.operands[1].mem.disp,'wrong field accepted')
        elif kind=='key-address':
            before=owner+old.size+old.operands[1].mem.disp
            after=owner+new.size+new.operands[1].mem.disp
            key=next(k for k in KEYS if read(before,len(k))==k.encode())
            require(read(after,len(key))!=key.encode(),'wrong key accepted')
        else:
            require(dest(new)!=dest(old),'wrong callee accepted')
        controls[kind]=controls.get(kind,0)+1
    require(all(int(rows[1]['fields'][n]['offset'],16)-int(rows[0]['fields'][n]['offset'],16)==0x1b20 for n in range(6)),'six deltas')
    text_section=elf.get_section_by_name('.text')
    for root,size,_,_,_,_ in ROOTS:
        require(text_section['sh_addr']<=root and root+size<=text_section['sh_addr']+text_section['sh_size'],'text membership')
    wanted=[r[0] for r in ROOTS]+[r[3] for r in ROOTS]+[r[4] for r in ROOTS]
    report=dict(target_sha256=SHA,capstone=capstone.__version__,fde_parser_sha256=hashlib.sha256((ROOT/'tools/fde_extents.py').read_bytes()).hexdigest(),fields=rows,
        fdes=[dict(start=hex(a),end=hex(a+fdes[a][0]),fde_va=hex(fdes[a][1]),sha256=hashlib.sha256(read(a,fdes[a][0])).hexdigest()) for a in wanted],
        controls=controls,nonshifted_fields=['bridge2 +0xba0','c_staking +0xd88'],
        instruction_rows=len(evidence),instruction_sha256=hashlib.sha256(raw.encode()).hexdigest())
    if '--record' in sys.argv:
        (HERE/'instructions.tsv').write_text(raw, encoding="utf-8")
        (HERE/'observations.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    else:
        require(raw==(HERE/'instructions.tsv').read_text(encoding="utf-8"),'recorded instructions')
        require(report==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'recorded observations')
    print(json.dumps(dict(status='PASS',fields=12,delta='0x1b20',controls=controls,instruction_rows=len(evidence))))

if __name__=='__main__': main()
