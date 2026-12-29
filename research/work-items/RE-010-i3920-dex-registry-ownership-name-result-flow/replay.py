#!/usr/bin/env python3
"""Static instruction/dataflow checks only; never executes captured code. MIT."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS = {0x434fae0:0x434fc29, 0x446ad60:0x446aee2,
           0x446aef0:0x446af68, 0x446af70:0x446b06e}

def require(test, message):
    if not test:
        raise ValueError(message)

def derive(data, known_bounds=None):
    sec = {s['name']:s for s in sections(data)}
    def offset(va):
        for s in sec.values():
            if s['name'] and s['address'] <= va < s['address']+s['size'] and s['type'] != 8:
                return s['offset']+va-s['address']
        raise ValueError(f'unmapped VA {va:x}')
    def raw(va, size):
        p=offset(va)
        return data[p:p+size]
    if known_bounds is None:
        _, fdes, _ = fde_extents(data)
        bounds = {f['start']:f for f in fdes}
    else:
        bounds = known_bounds
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    instructions={}; bodies=[]; contracts=[]
    for start,end in EXTENTS.items():
        require(bounds[start]['end']==end, 'FDE extent mismatch')
        body=raw(start,end-start)
        ins=list(md.disasm(body,start))
        require(sum(i.size for i in ins)==len(body), 'incomplete decode')
        instructions.update({i.address:i for i in ins})
        bodies.append({'start':hex(start),'end':hex(end),'file_offset':hex(offset(start)),
                       'fde_va':hex(bounds[start]['fde']),'cie_va':hex(bounds[start]['cie']),'size':len(body),'sha256':hashlib.sha256(body).hexdigest()})
    def at(va, mnemonic, operands):
        i=instructions[va]
        require((i.mnemonic,i.op_str)==(mnemonic,operands), f'instruction contract {va:x}')
        contracts.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
    at(0x446ad6b,'cmp','rcx, 4')
    at(0x446ad6f,'jne','0x446add8')
    at(0x446ad71,'cmp','dword ptr [rdx], 0x746f7073')
    at(0x446ad77,'je','0x446aec9')
    at(0x446ade8,'cmp','eax, 0x1a2')
    at(0x446aded,'jne','0x446ae0b')
    at(0x446adef,'mov','rax, qword ptr [rsp + 0x78]')
    at(0x446adf4,'mov','rax, qword ptr [rax + 0x50]')
    at(0x446add1,'mov','rax, qword ptr [rcx + r8 + 0x50]')
    at(0x446adf8,'mov','qword ptr [rbx + 8], 1')
    at(0x446ae00,'mov','qword ptr [rbx + 0x10], rax')
    at(0x446aec9,'mov','qword ptr [rbx + 8], 0')
    at(0x446aed1,'mov','word ptr [rbx], 0x1a2')
    # Callee produces a row pointer, NOT a PDI/Option<PDI> payload.
    at(0x446af99,'mov','r12, qword ptr [rsi + 8]')
    at(0x446afb0,'add','r12, 0x510')
    at(0x446aff5,'mov','r12, qword ptr [rsi + 8]')
    at(0x446b007,'mov','qword ptr [rbx + 8], r12')
    at(0x446b00b,'mov','cx, 0x1a2')
    at(0x446b015,'mov','word ptr [rbx], cx')
    at(0x446af53,'mov','rdi, r15')
    at(0x446aeff,'mov','r15, rdi')
    for va,i in instructions.items():
        if 0x446af02 <= va < 0x446af53:
            require('r15' not in [i.reg_name(r) for r in i.regs_access()[1]],'sret capture overwritten')
    # Resolve the actual link edges; no relocation masks.
    relsec=sec['.rela.dyn']; reloc={}
    for p in range(relsec['offset'],relsec['offset']+relsec['size'],24):
        place,info,add=struct.unpack_from('<QQq',data,p)
        if info==8:reloc[place]=add
    edges=[]
    for va in (0x434fb11,0x446addd,0x446af62):
        i=instructions[va]; o=i.operands[0]
        require(i.mnemonic in ('call','jmp') and o.type==X86_OP_MEM and i.reg_name(o.mem.base)=='rip','edge form')
        slot=i.address+i.size+o.mem.disp
        require(slot==0x64e6a68 and reloc.get(slot)==0x446af70,'lookup relocation')
        edges.append({'site':hex(va),'kind':i.mnemonic,'slot':hex(slot),'target':'0x446af70','bytes':i.bytes.hex()})
    # A straight-line def/use pass on the already selected error basic blocks.
    # Each byte is an origin label, not a value; no target instructions execute.
    # Labels 0..111 refer to the opaque callee Result storage at rsp+0x70.
    stack={0x70+i:i for i in range(112)}; out={}; regs={}
    aliases={'rax':('rax',0,8),'eax':('rax',0,4),'ax':('rax',0,2),
             'rcx':('rcx',0,8),'ecx':('rcx',0,4),'cx':('rcx',0,2)}
    for n in range(4):aliases[f'xmm{n}']=(f'xmm{n}',0,16)
    def read(i,o):
        if o.type==X86_OP_REG:
            name,lo,width=aliases[i.reg_name(o.reg)]
            return regs.get(name,['undefined']*16)[lo:lo+width]
        require(o.type==X86_OP_MEM and i.reg_name(o.mem.base)=='rsp' and not o.mem.index,'source operand')
        return [stack.get(o.mem.disp+k,'undefined') for k in range(o.size)]
    def write(i,o,value):
        if o.type==X86_OP_REG:
            name,lo,width=aliases[i.reg_name(o.reg)]
            v=regs.setdefault(name,['undefined']*16)
            v[lo:lo+width]=value[:width]
            if width==4:v[4:8]=['zero']*4
            return
        require(o.type==X86_OP_MEM and not o.mem.index,'destination operand')
        base=i.reg_name(o.mem.base)
        require(base in ('rsp','rbx'),'destination base')
        dest=stack if base=='rsp' else out
        for k in range(o.size):dest[o.mem.disp+k]=value[k]
    selected=[instructions[0x446ade3]]+[i for a,i in sorted(instructions.items()) if 0x446ae0b<=a<0x446aebd]
    for i in selected:
        require(i.mnemonic in ('mov','movzx','movaps'),'unexpected error-block operation')
        value=read(i,i.operands[1])
        if i.mnemonic=='movzx': value+=['zero']*(i.operands[0].size-len(value))
        write(i,i.operands[0],value)
    require(out==dict(enumerate(range(112))), 'error Result byte provenance is not identity')
    # A wrong edge/end is rejected independently of whole-file digest checking.
    require(instructions[0x446ae04].op_str=='0x446aed1','Some join')

    compact=['# Contract instructions (ELF VA, raw bytes, Capstone Intel)',*contracts,'# Error-path byte provenance instructions']
    for i in selected:
        compact.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
    observations={'target_sha256':SHA,'extents':bodies,'lookup_edges':edges,
        'error_copy':{'source_stack_offset':'0x70','size':112,'output_to_source_byte':list(out.values()),
                      'writes_outside_result':False},
        'success_writes':{'Some':{'tag_offset':0,'tag_width':2,'tag':418,'option_offset':8,'option_word':1,'pdi_offset':16},
                          'None':{'tag_offset':0,'tag_width':2,'tag':418,'option_offset':8,'option_word':0}},
        'limits':'Static path-conditioned def/use only; opaque bytes include padding, not declared initialized Rust fields.'}
    return observations,'\n'.join(compact)+'\n',offset,bounds

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--write',action='store_true');args=parser.parse_args()
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    result,raw,offset,bounds=derive(data)
    controls=[]
    # Mutate instruction operands/relocation in memory; never run or save a mutant binary.
    for label,va,delta in [('error_copy_last_store',0x446aebc,0x10),
                          ('ok_discriminant',0x446ade9,1),
                          ('spot_length_boundary',0x446ad6e,1),
                          ('returned_pdi_offset',0x446adf7,1),
                          ('option_some_tag',0x446adfc,1),
                          ('lookup_slot_displacement',0x446addf,1)]:
        b=bytearray(data);b[offset(va)]^=delta
        try:derive(bytes(b), bounds)
        except ValueError: controls.append(label)
        else:raise ValueError('accepted mutation '+label)
    wrong_bounds={k:dict(v) for k,v in bounds.items()}
    wrong_bounds[0x446ad60]['end']+=1
    try:derive(data, wrong_bounds)
    except ValueError:controls.append('FDE_end_shift_rejected')
    else:raise ValueError('accepted FDE end shift')
    controls.append('digest_bit_flip_rejected')
    b=bytearray(data);b[0]^=1
    require(hashlib.sha256(b).hexdigest()!=SHA,'digest control')
    for edge in (0,1,2,7,8,15,16,110,111):
        require(result['error_copy']['output_to_source_byte'][edge]==edge,'copy boundary')
    require(len(result['error_copy']['output_to_source_byte'])==112,'copy upper boundary')
    result['negative_controls']=controls
    text=json.dumps(result,indent=2)+'\n'
    if args.write:
        (HERE/'observations.json').write_text(text, encoding="utf-8")
        (HERE/'error-flow.tsv').write_text(raw, encoding="utf-8")
    else:
        require((HERE/'observations.json').read_text(encoding="utf-8")==text,'observations changed')
        require((HERE/'error-flow.tsv').read_text(encoding="utf-8")==raw,'raw flow changed')
    print(f'PASS node115 {SHA}: 4 FDEs; 3 resolved lookup edges; 112/112 error-byte origins; 8 negative controls; 9 boundary checks')
    print(f'Python {sys.version.split()[0]}; Capstone {capstone.__version__}; no captured code executed')

if __name__=='__main__':main()
