#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline target/layout verification and Rust seed compilation. Never loads target code."""
import argparse, bisect, hashlib, io, json, platform, struct, subprocess
from pathlib import Path
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_RSP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x1d07d00, 3278
CS = Cs(CS_ARCH_X86, CS_MODE_64); CS.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args, cwd=ROOT, text=True)
def decode(b, base):
    ins = list(CS.disasm(b, base))
    assert sum(i.size for i in ins) == len(b), 'incomplete instruction decoding'
    return ins

def masked(b, base):
    out = bytearray(b); masks = []
    for i in decode(b, base):
        off = i.address - base
        # Mask external reference operands only; internal branches and all layout constants stay.
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            start, size, why = off+i.imm_offset, i.imm_size, 'direct-call rel32'
        elif any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            start, size, why = off+i.disp_offset, i.disp_size, 'RIP-relative displacement'
        else: continue
        masks.append({'offset':start,'size':size,'kind':why})
        out[start:start+size] = bytes(size)
    return bytes(out), masks

def facts(ins, leaf, key_base=None, len_offset=None):
    if len_offset is None: len_offset = leaf-2
    def memory(disp, size=None, indexed=None):
        return [hex(i.address) for i in ins for o in i.operands
                if o.type == X86_OP_MEM and o.mem.base not in (X86_REG_RSP, X86_REG_RIP)
                and o.mem.disp == disp and (size is None or o.size == size)
                and (indexed is None or bool(o.mem.index) == indexed)]
    def alloc(n):
        return [hex(i.address) for i in ins if i.mnemonic == 'mov' and len(i.operands)==2
                and i.op_str == f'edi, {hex(n)}']
    result = {'leaf_alloc':alloc(leaf), 'internal_alloc':alloc(leaf+96),
              'len_u16':memory(len_offset,2), 'parent_idx_u16':memory(len_offset-2,2),
              'edges_u64':memory(leaf,8,True)}
    if key_base is not None: result['key_array']=memory(key_base,None,True)
    return result

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--record',action='store_true'); args=parser.parse_args()
    out=ROOT/'work/r6w06-replay'; out.mkdir(parents=True,exist_ok=True)
    blob=TARGET.read_bytes(); assert sha(blob)==DIGEST, 'target digest mismatch'
    e=ELFFile(io.BytesIO(blob)); text=e.get_section_by_name('.text'); tb=text.data(); ta=text['sh_addr']
    def body(a,n):
        assert ta<=a and a+n<=ta+len(tb)
        return tb[a-ta:a-ta+n]
    ranges=sorted((x['initial_location'], x['address_range']) for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE))
    assert (START,SIZE) in ranges, 'FDE extent mismatch'
    b=body(START,SIZE); ins=decode(b,START); target_facts=facts(ins,1200,976)
    assert all(target_facts.values()), target_facts
    # Instruction-level evidence anchors; assert actual operands, not addresses alone.
    expected={0x1d08414:('lea','rcx, [rax + rax*4]'),
              0x1d0841f:('mov','dword ptr [rbp + rcx*4 + 0x3e0], edx'),
              0x1d0842e:('movups','xmmword ptr [rbp + rcx*4 + 0x3d0], xmm0'),
              0x1d08436:('imul','rax, rax, 0x58'),
              0x1d0843a:('mov','qword ptr [rbp + rax + 8], r12'),
              0x1d083b0:('cmp','rax, 0xb'),
              0x1d07e6f:('lea','rcx, [r14 + 0x70]')}
    byaddr={i.address:i for i in ins}
    anchors=[]
    for a,(m,o) in expected.items():
        i=byaddr[a]; assert (i.mnemonic,i.op_str)==(m,o),(hex(a),i.op_str)
        anchors.append({'va':hex(a),'hex':i.bytes.hex(),'instruction':m+' '+o})
    # Corrupt the encoded stride constant; the operand assertion must detect it.
    altered=bytearray(b); stride=byaddr[0x1d08436]; altered[stride.address-START+stride.imm_offset]^=1
    changed={i.address:i for i in decode(altered,START)}
    assert changed[stride.address].op_str != expected[stride.address][1]
    norm,masks=masked(b,START)
    assert masked(altered,START)[0] != norm, 'stride corruption was masked'
    reference_flip=bytearray(b); reference_flip[masks[0]['offset']]^=1
    assert masked(reference_flip,START)[0] == norm, 'declared reference mask failed'
    caller_raw=[]
    twins=[]
    for a,n in ranges:
        if n!=SIZE: continue
        other=body(a,n); nm,ms=masked(other,a)
        twins.append({'va':hex(a),'size':n,'sha256':sha(other),
                      'raw_equal_bytes':sum(x==y for x,y in zip(b,other)),
                      'masked_equal':nm==norm,'mask_structure_equal':ms==masks})
    # Find direct call candidates, then validate boundaries against containing FDE disassembly.
    starts=[a for a,n in ranges]; callers=[]; pos=0
    while True:
        pos=tb.find(b'\xe8',pos)
        if pos<0: break
        a=ta+pos
        if pos+5<=len(tb) and a+5+struct.unpack_from('<i',tb,pos+1)[0]==START:
            idx=bisect.bisect_right(starts,a)-1; fa,fn=ranges[idx]
            if fa<=a<a+5<=fa+fn:
                hit=next((i for i in decode(body(fa,fn),fa) if i.address==a),None)
                if hit and hit.mnemonic=='call' and hit.operands[0].imm==START:
                    callers.append({'call_va':hex(a),'caller_fde_start':hex(fa),'caller_fde_size':fn,'hex':hit.bytes.hex()})
                    caller_raw.extend(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in decode(body(fa,fn),fa))
        pos+=1
    calls=[]
    for i in ins:
        if i.mnemonic=='call':
            row={'va':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'hex':i.bytes.hex()}
            if i.operands[0].type==X86_OP_IMM: row['callee_va']=hex(i.operands[0].imm)
            elif i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
                row['slot_va']=hex(i.address+i.size+i.operands[0].mem.disp)
            calls.append(row)
    # Compile two fresh output directories serially (one codegen unit, no Cargo/network).
    flags=['--edition=2021','--crate-name','r6w06_candidates','--crate-type=cdylib',
           '-C','opt-level=3','-C','overflow-checks=yes','-C','lto=thin',
           '-C','codegen-units=1','-C','save-temps=yes']
    commands=[]; images=[]; texts=[]
    for label in ('build-a','build-b'):
        dest=out/label; dest.mkdir(exist_ok=True)
        command=['rustc','+1.95.0',str(P.relative_to(ROOT)/'candidates.rs'),*flags,'--out-dir',str(dest.relative_to(ROOT))]
        commands.append(command)
        result=subprocess.run(command,cwd=ROOT,text=True,capture_output=True)
        (out/(label+'.log')).write_text(result.stdout+result.stderr, encoding="utf-8")
        assert result.returncode==0, result.stderr
        image=(dest/'libr6w06_candidates.so').read_bytes(); images.append(image)
        texts.append(ELFFile(io.BytesIO(image)).get_section_by_name('.text').data())
    assert texts[0]==texts[1], 'two-build text mismatch'
    ce=ELFFile(io.BytesIO(images[0])); ct=ce.get_section_by_name('.text'); cb=ct.data(); ca=ct['sh_addr']
    candidates=[]; excerpts=[]
    for s in ce.get_section_by_name('.symtab').iter_symbols():
        if not s.name.startswith(('k16_v','k20_v','k24_v')): continue
        k=int(s.name[1:3]); v=int(s.name[5:7]); base=8+11*v
        leaf=(base+11*k+4+7)//8*8
        code=cb[s['st_value']-ca:s['st_value']-ca+s['st_size']]
        ci=decode(code,s['st_value'])
        lengths={i.operands[0].mem.disp for i in ci if i.mnemonic=='cmp' and len(i.operands)==2
                 and i.operands[0].type==X86_OP_MEM and i.operands[0].size==2
                 and i.operands[1].type==X86_OP_IMM and i.operands[1].imm==11}
        assert len(lengths)==1, (s.name,lengths)
        length_offset=lengths.pop(); cf=facts(ci,leaf,len_offset=length_offset)
        assert all(cf.values()),(s.name,cf)
        tf=facts(ci,1200,976)
        candidates.append({'symbol':s.name,'key_size':k,'value_size':v,'key_alignment':1,'value_alignment':8,
                           'leaf_bytes':leaf,'internal_bytes':leaf+96,'len_offset':length_offset,
                           'symbol_bytes':len(code),'sha256':sha(code),'observed_layout':cf,
                           'all_target_layout_markers_present':all(tf.values()),
                           'raw_full_body_equal':code==b})
        wanted={int(a,16) for vals in cf.values() for a in vals[:2]}
        excerpts.extend(f'{s.name} {i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ci if i.address in wanted)
    candidates.sort(key=lambda x:x['symbol'])
    assert len(candidates)==10
    assert [x['symbol'] for x in candidates if x['all_target_layout_markers_present']]==['k20_v88','k20_v88_drop']
    assert not any(x['raw_full_body_equal'] for x in candidates)
    result={'target_sha256':DIGEST,'target_va':hex(START),'target_end':hex(START+SIZE),
            'target_file_offset':hex(text['sh_offset']+START-ta),'fde_bytes':SIZE,
            'body_sha256':sha(b),'decoded_instructions':len(ins),'anchors':anchors,
            'observed_layout':target_facts,'calls':calls,'validated_direct_callers':callers,
            'same_size_fdes':twins,'normalization_masks':masks,
            'candidates':candidates,'build_commands':commands,'two_build_text_equal':True,
            'compiled_text_sha256':sha(texts[0]),
            'controls':{'stride_immediate_flip_detected':True,'stride_flip_survives_normalization':True,'declared_call_operand_mask_control':True,'eight_wrong_size_seeds_rejected':True},
            'versions':{'rustc':run(['rustc','+1.95.0','-vV']).strip(),'python':platform.python_version(),
                        'capstone':capstone.__version__,'pyelftools':elftools.__version__,
                        'objdump':run(['objdump','--version']).splitlines()[0]}}
    # Destination is work/ by default. Record is explicit and only modifies this packet.
    data=json.dumps(result,indent=2,sort_keys=True)+'\n'; (out/'measurements.json').write_text(data, encoding="utf-8")
    raw='\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    (out/'callers.asm').write_text('\n'.join(caller_raw)+'\n', encoding="utf-8")
    (out/'target.asm').write_text(raw, encoding="utf-8"); (out/'candidate-excerpts.asm').write_text('\n'.join(excerpts)+'\n', encoding="utf-8")
    if args.record:
        (P/'callers.asm').write_text('\n'.join(caller_raw)+'\n', encoding="utf-8")
        (P/'measurements.json').write_text(data, encoding="utf-8"); (P/'target.asm').write_text(raw, encoding="utf-8")
        (P/'candidate-excerpts.asm').write_text('\n'.join(excerpts)+'\n', encoding="utf-8")
    else:
        assert json.loads((P/'measurements.json').read_text(encoding="utf-8"))==result,'recorded measurements drift'
        for name in ('target.asm','callers.asm','candidate-excerpts.asm'):
            assert (P/name).read_bytes()==(out/name).read_bytes(), name+' drift'
    print(json.dumps({'fde_bytes':SIZE,'direct_callers':callers,'same_size_fdes':twins,
                      'candidates':[(x['symbol'],x['symbol_bytes'],x['all_target_layout_markers_present']) for x in candidates],
                      'two_build_text_equal':True,'controls':'pass'},indent=2))
if __name__=='__main__': main()
