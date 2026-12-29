#!/usr/bin/env python3
"""Offline static decoding and store-effect comparison; no captured execution."""
import hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x15d09e0,0x15d14eb

def require(ok,why):
    if not ok: raise ValueError(why)

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_sections():
            off=va-s['sh_addr']
            if s['sh_type']!='SHT_NOBITS' and 0<=off and off+n<=s['sh_size']:
                return s.data()[off:off+n]
        raise ValueError('unmapped VA')
    dwarf=elf.get_dwarf_info(); eh=dwarf.eh_frame_sec
    frames=CallFrameInfo(eh.stream,eh.size,eh.address,dwarf.structs,True)
    hdr=elf.get_section_by_name('.eh_frame_hdr');h=hdr.data();base=hdr['sh_addr']
    require(h[:4]==bytes.fromhex('011b033b'),'unwind encoding')
    idx={base+a:base+b for a,b in struct.iter_unpack('<ii',h[12:])}
    fde=frames._parse_entry_at(idx[START]-eh.address)
    require(fde['initial_location']==START and fde['address_range']==END-START,'FDE extent')
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    body=read(START,END-START); ins=list(md.disasm(body,START)); pcs={i.address for i in ins}
    require(sum(i.size for i in ins)==len(body),'complete linear decode')
    require(read(END,5)==b'\xcc'*5,'following padding')
    def check_targets(actual,expected):
        require(actual==expected and all(t in pcs for t in actual),'dispatch mapping')
    tables=[]
    specs=[(0x469998,[0x15d0a0e,0x15d1358,0x15d134b,0x15d0a24,0x15d0a55],0x39),
           (0x4699ac,[0x15d0a87,0x15d1374,0x15d1365,0x15d0ba3],0x120),
           (0x4699bc,[0x15d0bcd,0x15d1383,0x15d1392,0x15d0c3c,0x15d0f20],0xe0)]
    for va,expected,offset in specs:
        raw=read(va,4*len(expected)); targets=[va+x for x in struct.unpack('<'+'i'*len(expected),raw)]
        check_targets(targets,expected)
        tables.append(dict(va=hex(va),frame_offset=hex(offset),bytes=raw.hex(),targets=list(map(hex,targets))))
    # Validate every switch's load/LEA/index/add/jump sequence, including selector width.
    for j,i in enumerate(ins):
        if i.mnemonic=='jmp' and i.op_str=='rax':
            lea,load,add=ins[j-3:j]; tab=lea.address+lea.size+lea.operands[1].mem.disp
            require(tab in [x[0] for x in specs] and load.op_str=='rax, dword ptr [rcx + rax*4]' and add.op_str=='rax, rcx','switch instructions')
    bypc={i.address:i for i in ins}
    for pc,operand in [(0x15d09fa,'eax, byte ptr [rsi + 0x39]'),(0x15d0a64,'eax, byte ptr [rbx + 0x120]'),(0x15d0bb2,'eax, byte ptr [rbx + 0xe0]')]:
        require(bypc[pc].mnemonic=='movzx' and bypc[pc].op_str==operand,'state selector')
    direct_edges=[]; calls=[]
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type==cs.CS_OP_IMM:
            t=i.operands[0].imm;require(t in pcs,'direct branch boundary');direct_edges.append([hex(i.address),hex(t)])
        if i.mnemonic=='call':calls.append(dict(va=hex(i.address),operand=i.op_str))
    # A store-only static abstract summary. No instruction is executed; only MOV
    # assignments and final unconditional JMP are accepted. Registers are explicitly
    # rebound to known ABI/context pointers; this is not byte normalization.
    def effects(seq,regs,stack):
        result=[]; regs=dict(regs)
        for i in seq:
            if i.mnemonic in ('ret','jmp'):continue
            require(i.mnemonic=='mov','unsupported projection instruction')
            dst,src=i.operands
            if src.type==cs.CS_OP_IMM:v=src.imm
            elif src.type==cs.CS_OP_REG:v=regs[i.reg_name(src.reg)]
            else:
                require(i.reg_name(src.mem.base)=='rsp' and src.mem.index==0,'stack alias')
                v=stack[src.mem.disp]
            if dst.type==cs.CS_OP_REG:regs[i.reg_name(dst.reg)]=v
            else:
                require(dst.mem.index==0,'indexed store')
                obj,off=regs[i.reg_name(dst.mem.base)]
                result.append([obj,off+dst.mem.disp,dst.size,v])
        return result
    def native_effect(name,blob=body):
        decoded={i.address:i for i in md.disasm(blob,START)}
        ranges=([(0x15d0a46,0x15d0a55)] if name=='http_pending' else [(0x15d12d1,0x15d12eb)])+[(0x15d123c,0x15d123f)]
        seq=[i for lo,hi in ranges for pc,i in decoded.items() if lo<=pc<hi]
        require(seq[-2].mnemonic=='jmp' and seq[-2].operands[0].imm==0x15d123c,'pending join')
        return effects(seq,{'r12':('output',0),'rbx':('frame',0)},{0x88:('frame',0x120)})
    require(read(0x15d0a55,7)==bytes.fromhex('488d8320010000'),'TLS frame alias')
    require(read(0x15d0a5c,8)==bytes.fromhex('4889842488000000'),'TLS saved alias')
    flags=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','lto=thin']
    with tempfile.TemporaryDirectory(dir=P) as td:
        objs=[]
        for k in range(2):
            out=Path(td)/f'p{k}.o'
            subprocess.run(['rustc','+1.95.0',*flags,str(P/'pending.rs'),'-o',str(out)],check=True)
            objs.append(out.read_bytes())
        require(objs[0]==objs[1],'two-build object identity')
        require(objs[0]==(P/'pending.o').read_bytes(),'archived object identity')
        obj=ELFFile(io.BytesIO(objs[0])); comparison=[]
        for name in ('http_pending','tls_pending'):
            raw=obj.get_section_by_name('.text.'+name).data()
            native=native_effect(name)
            source=effects(list(md.disasm(raw,0)),{'rdi':('output',0),'rsi':('frame',0)},{})
            require(native==source,'store-effect comparison')
            comparison.append(dict(name=name,source_bytes=raw.hex(),source_extent=len(raw),native_store_effects=native,source_store_effects=source,status='store-projection-equal; not whole-function or byte equal'))
    changed=bytearray(body);changed[0x15d0a4a-START]=5
    require(native_effect('http_pending',changed)!=native_effect('http_pending'),'output-tag corruption control')
    changed=bytearray(body);changed[0x15d0a4f-START]=2
    require(native_effect('http_pending',changed)!=native_effect('http_pending'),'resume-state corruption control')
    bad=list(specs[0][1]);bad[3]=bad[4]
    require(all(x in pcs for x in bad),'control must use valid internal targets')
    try: check_targets(bad,specs[0][1])
    except ValueError: pass
    else: raise ValueError('dispatch corruption accepted')
    result=dict(target_sha256=SHA,coordinate_system='ELF VA',start=hex(START),end=hex(END),length=len(body),fde_va=hex(idx[START]),body_sha256=hashlib.sha256(body).hexdigest(),instruction_count=len(ins),following_padding=read(END,5).hex(),dispatch_tables=tables,direct_branch_count=len(direct_edges),call_sites=calls,comparison=comparison,controls=['output tag 4 -> 5 detected','HTTP resume state 3 -> 2 detected','internal dispatch target substitution differs'],rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),rust_flags=flags,capstone=cs.__version__,pyelftools=elftools.__version__,compiled_object_sha256=hashlib.sha256(objs[0]).hexdigest(),two_builds_identical=True,normalization_masks=[],whole_function_compared=False)
    rendered=json.dumps(result,indent=2)+'\n'
    expected=P/'measurements.json'
    if expected.exists():require(expected.read_text(encoding="utf-8")==rendered,'record replay differs')
    else:expected.write_text(rendered, encoding="utf-8")
    evidence='\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    rawpath=P/'native.txt'
    if rawpath.exists():require(rawpath.read_text(encoding="utf-8")==evidence,'raw replay differs')
    else:rawpath.write_text(evidence, encoding="utf-8")
    print(f'PASS #115 FDE {START:x}..{END:x}: {len(body)} bytes, {len(ins)} instructions; 3 dispatch tables; 2 store projections; 3 controls; two identical Rust objects. No captured execution.')
if __name__=='__main__':main()
