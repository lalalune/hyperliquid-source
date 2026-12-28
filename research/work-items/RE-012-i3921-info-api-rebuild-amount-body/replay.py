#!/usr/bin/env python3
"""Offline complete amount-body rebuild; never executes the captured ELF. MIT."""
import hashlib, io, json, os, struct, subprocess, decimal, math
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
OUT = ROOT / 'work/amount-body-115'
OUT.mkdir(parents=True, exist_ok=True)
def digest(b): return hashlib.sha256(b).hexdigest()
def run(args, **kw): return subprocess.check_output(args, cwd=ROOT, **kw)
def read(e, b, a, n):
    for s in e.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']:
            o = s['p_offset']+a-s['p_vaddr']; return b[o:o+n]
    raise AssertionError(('unmapped',hex(a),n))
def decode(b, va):
    cs = Cs(CS_ARCH_X86,CS_MODE_64); cs.detail=True
    ins = list(cs.disasm(b,va)); assert sum(i.size for i in ins)==len(b)
    starts={i.address for i in ins}
    for i in ins:
        if CS_GRP_JUMP in i.groups and i.operands[0].type==X86_OP_IMM:
            to=i.operands[0].imm
            if va <= to < va+len(b): assert to in starts
    return ins

def oracle(bits):
    x=struct.unpack('<d',struct.pack('<Q',bits))[0]
    if math.isnan(x):return 'NaN'
    if math.isinf(x):return '-inf' if x<0 else 'inf'
    with decimal.localcontext() as c:
        c.prec=1200
        v=decimal.Decimal.from_float(x).quantize(decimal.Decimal('0.0000000001'),rounding=decimal.ROUND_HALF_EVEN)
        s=format(v,'f').rstrip('0')
    if s.endswith('.'):s+='0'
    return '0.0' if s=='-0.0' else s

def main():
    for name,want in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
        assert digest((ROOT/name).read_bytes())==want, name
    target=json.loads((P/'target.json').read_text(encoding="utf-8"))
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert digest(b)==target['target_sha256']
    e=ELFFile(io.BytesIO(b)); originals={}
    for r in target['records']:
        a,z=r['start'],r['end']; raw=read(e,b,a,z-a)
        assert digest(raw)==r['sha256'];decode(raw,a);originals[a]=raw
        for kind in ('fde','cie'):
            saved=bytes.fromhex(r[kind+'_bytes']); assert read(e,b,r[kind],len(saved))==saved
        f=bytes.fromhex(r['fde_bytes'])
        assert r['fde']+8+struct.unpack_from('<i',f,8)[0]==a
        assert struct.unpack_from('<i',f,12)[0]==z-a
        assert r['fde']+4-struct.unpack_from('<I',f,4)[0]==r['cie']
    for r in json.loads((P/'helper-records.json').read_text(encoding="utf-8")):
        assert digest(read(e,b,r['start'],r['end']-r['start']))==r['target_body_sha256']
    assert target['seed_record']['items']==[]
    rels={}
    for sec in e.iter_sections():
        if isinstance(sec,RelocationSection):
            for r in sec.iter_relocations():
                if r['r_info_type']==8:rels[r['r_offset']]=r['r_addend']
    # Direct ownership chain from the margin-summary serializer to its value writer.
    def call(a,to):
        return any(i.mnemonic in ('call','jmp') and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==to for i in decode(originals[a],a))
    assert call(0x2f13cb0,0x2ebfd30) and call(0x2ebfd30,0x2edf980)
    assert any(i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP and i.address+i.size+i.operands[0].mem.disp==0x64e5bd8 for i in decode(originals[0x2edf980],0x2edf980))
    assert rels[0x64e5bd8]==0x44a61d0
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(OUT/'build'),RUSTFLAGS='-C save-temps')
    with (OUT/'build.log').open('wb') as log:
        subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','--manifest-path',str(P/'Cargo.toml')],cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    found=[]
    for obj in (OUT/'build/release/deps').glob('*.o'):
        ob=obj.read_bytes()
        if ob[:4]!=b'\x7fELF':continue
        oe=ELFFile(io.BytesIO(ob));st=oe.get_section_by_name('.symtab')
        if st is None:continue
        for sym in st.iter_symbols():
            if sym.name!='recovered_amount' or not sym['st_size']:continue
            sec=oe.get_section(sym['st_shndx']);start=sym['st_value'];size=sym['st_size']
            body=sec.data()[start:start+size];rr=[]
            for rs in oe.iter_sections():
                if not isinstance(rs,RelocationSection) or rs['sh_info']!=sym['st_shndx']:continue
                syms=oe.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    if not start<=r['r_offset']<start+size:continue
                    symbol=syms.get_symbol(r['r_info_sym']); name=symbol.name
                    if 'Display3fmt' in name: dest=0x64e0a78;role='f64 Display GOT'
                    elif 'format_inner' in name:dest=0x64df6e8;role='alloc fmt format_inner GOT'
                    elif name=='_rjem_malloc':dest=0x64df480;role='jemalloc malloc GOT'
                    elif name=='_rjem_sdallocx':dest=0x64df4a0;role='jemalloc sdallocx GOT'
                    elif 'handle_error' in name:dest=0x64df498;role='allocation error GOT'
                    elif name=='_Unwind_Resume':dest=0x63f0a50;role='Unwind Resume PLT'
                    elif name.startswith('.Lanon.'):
                        data=oe.get_section(symbol['st_shndx']).data()[symbol['st_value']:symbol['st_value']+symbol['st_size']]
                        assert data==read(e,b,0x459898,8);dest=0x459898;role='precision 10 template'
                    else:raise AssertionError(name)
                    kind=r['r_info_type'];assert kind in (2,4,9) and r['r_addend']==-4
                    assert kind==(2 if role=='precision 10 template' else 4 if role=='Unwind Resume PLT' else 9)
                    rr.append(dict(offset=r['r_offset']-start,kind=kind,addend=-4,symbol=name,role=role,destination=dest,target_rela_addend=rels.get(dest)))
            found.append((body,rr))
    assert len(found)==1
    body,rr=found[0];assert len(rr)==8
    eb=(OUT/'build/release/amount').read_bytes(); ee=ELFFile(io.BytesIO(eb))
    ss=[s for s in ee.get_section_by_name('.symtab').iter_symbols() if s.name=='recovered_amount']
    assert len(ss)==1 and ss[0]['st_size']==len(body)
    ff=[f for f in ee.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE) and f['initial_location']==ss[0]['st_value']]
    assert len(ff)==1 and ff[0]['address_range']==len(body)
    decode(read(ee,eb,ss[0]['st_value'],len(body)),ss[0]['st_value'])
    linked=bytearray(body)
    for r in rr:struct.pack_into('<i',linked,r['offset'],r['destination']-4-(0x44a61d0+r['offset']))
    target_body=originals[0x44a61d0]
    original_refs=[]
    for i in decode(target_body,0x44a61d0):
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP: original_refs.append(i.address+i.size+op.mem.disp)
        if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:original_refs.append(i.operands[0].imm)
    assert original_refs==[r['destination'] for r in rr]
    # Bypass body-hash guard: force each internal conditional edge into an instruction.
    cfg_controls=0
    for i in decode(target_body,0x44a61d0):
        if CS_GRP_JUMP not in i.groups or i.operands[0].type!=X86_OP_IMM:continue
        dest=i.operands[0].imm
        if not 0x44a61d0<=dest<0x44a6312:continue
        bad=bytearray(target_body)
        disp=dest+1-(i.address+i.size)
        try: encoded=disp.to_bytes(i.imm_size,'little',signed=True)
        except OverflowError:continue
        offset=i.address-0x44a61d0+i.imm_offset
        bad[offset:offset+i.imm_size]=encoded
        try:decode(bytes(bad),0x44a61d0)
        except AssertionError:cfg_controls+=1
        else:raise AssertionError('CFG control accepted interior destination')
    assert cfg_controls>0
    # Strict equality controls reject every byte flip and changed relocation placement.
    # These are only credited as identity controls when the positive comparison succeeds.
    equal=bytes(linked)==target_body
    controls=0
    if equal:
        for k in range(len(linked)):
            changed=bytearray(linked);changed[k]^=1;assert changed!=target_body;controls+=1
        for r in rr:
            changed=bytearray(linked);struct.pack_into('<i',changed,r['offset'],r['destination']-3-(0x44a61d0+r['offset']));assert changed!=target_body;controls+=1
        for changed in (linked[:-1],linked+b'\0'):assert changed!=target_body;controls+=1
    # Deterministic binary64 boundaries, ties, specials, and broad bit-pattern controls.
    bits={0,1,0x8000000000000000,0x8000000000000001,0x7ff0000000000000,0xfff0000000000000,0x7fefffffffffffff,0xffefffffffffffff}
    for x in (5e-11,1.5e-10,0.125,1.23456789015,1.0,10.0,1e20):
        w=struct.unpack('<Q',struct.pack('<d',x))[0]
        for d in (-1,0,1):
            bits.add(w+d);bits.add((w+d)|(1<<63))
    for k in range(52):
        bits.add(0x7ff0000000000000|(1<<k));bits.add(0xfff0000000000000|(1<<k))
    state=0x3921115
    for _ in range(4096):
        state=(state*6364136223846793005+1442695040888963407)&((1<<64)-1);bits.add(state)
    bits=sorted(bits);expect=[oracle(w) for w in bits];actual=[]
    exe=OUT/'build/release/amount'
    for k in range(0,len(bits),128): actual+=run([str(exe),*[f'{w:016x}' for w in bits[k:k+128]]],text=True).splitlines()
    assert actual==expect
    # The oracle distinguishes dropping the final .0 and retaining negative zero.
    assert oracle(0)=='0.0' and oracle(1<<63)=='0.0' and oracle(0x7ff0000000000001)=='NaN'
    mutation_counts = {}
    source=(P/'amount.rs').read_text(encoding="utf-8")
    variants={'baseline': source, 'precision9': source.replace('{value:.10}', '{value:.9}'),
              'keep_negative_zero': source.replace('text == "-0.0"', 'text == "never"'),
              'drop_final_zero': source.replace(' && !text.ends_with(".0")', '')}
    for name,code in variants.items():
        d=OUT/'controls'/name;d.mkdir(parents=True,exist_ok=True)
        (d/'amount.rs').write_text(code, encoding="utf-8")
        driver=(P/'driver.rs').read_text(encoding="utf-8").replace('#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n','')
        (d/'driver.rs').write_text(driver, encoding="utf-8")
        run(['rustc','+1.95.0','--edition=2021','-O',str(d/'driver.rs'),'-o',str(d/'probe')])
        output=[]
        for k in range(0,len(bits),128):output+=run([str(d/'probe'),*[f'{w:016x}' for w in bits[k:k+128]]],text=True).splitlines()
        assert len(output)==len(expect)
        count=sum(x!=y for x,y in zip(output,expect))
        assert count==0 if name=='baseline' else count>0
        mutation_counts[name]=count
    result=dict(cfg_corruption_controls=cfg_controls,source_mutation_mismatches=mutation_counts,target_sha256=target['target_sha256'],target_start=hex(0x44a61d0),target_end=hex(0x44a6312),source_length=len(body),target_length=len(target_body),source_sha256=digest(body),linked_sha256=digest(linked),target_body_sha256=digest(target_body),raw_equal=equal,normalization_masks=[],aligned_equal_bytes=sum(a==z for a,z in zip(linked,target_body)) if len(linked)==len(target_body) else None,relocations=rr,identity_controls=controls,decimal_cases=len(bits),decimal_output_sha256=digest(('\n'.join(actual)+'\n').encode()),compiler=run(['rustc','+1.95.0','--version'],text=True).strip())
    (OUT/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    (OUT/'compiler-body.hex').write_text(body.hex()+'\n', encoding="utf-8")
    (OUT/'linked-body.hex').write_text(linked.hex()+'\n', encoding="utf-8")
    (OUT/'compiler-disassembly.txt').write_text('\n'.join(f'{i.address:08x} {i.bytes.hex():22} {i.mnemonic} {i.op_str}'.rstrip() for i in decode(body,0))+'\n', encoding="utf-8")
    if (P/'comparison.json').exists():assert result==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
    print(json.dumps({k:result[k] for k in ('source_length','target_length','raw_equal','identity_controls','decimal_cases','decimal_output_sha256')},sort_keys=True))
if __name__=='__main__':main()
