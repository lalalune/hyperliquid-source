#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection and execution of independently compiled Rust only."""
import hashlib, io, json, pathlib, random, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2e84d00,0x2e84da2

def check(ok, why):
    if not ok: raise ValueError(why)
def run(args,**kw):return subprocess.check_output(args,text=True,**kw)
def main():
    target=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(target).hexdigest()==SHA,'target digest')
    e=ELFFile(io.BytesIO(target))
    def raw(a,n):
        for s in e.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
                o=s['p_offset']+a-s['p_vaddr'];return target[o:o+n]
        raise ValueError('unmapped VA')
    body=raw(START,END-START)
    expected=json.loads((P/'raw.json').read_text(encoding="utf-8"))
    def validate(b):check(b.hex()==expected['body_hex'],'full helper bytes')
    validate(body)
    negative=0
    for i in range(len(body)):
        b=bytearray(body);b[i]^=1
        try:validate(b)
        except ValueError:negative+=1
        else:raise AssertionError('mutation accepted')
    for b in (body[:-1],body+b'\x90'):
        try:validate(b)
        except ValueError:negative+=1
        else:raise AssertionError('extent corruption accepted')
    fdes=[x for x in e.get_dwarf_info().EH_CFI_entries() if hasattr(x,'header') and x.header.get('initial_location')==START]
    check(len(fdes)==1 and fdes[0].header['address_range']==len(body),'FDE range')
    rel={}
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA':
            for r in s.iter_relocations():
                if r['r_offset'] in [0x645ad48,0x64c4090,0x64e0840,0x64df770]:
                    check(r['r_info_type']==8,'relative relocation type');rel[r['r_offset']]=r['r_addend']
    check(rel=={int(k,16):v for k,v in expected['relocations'].items()},'relocation identities')
    check(raw(rel[0x645ad48],39)==b'z_forks/hyper-fork/src/proto/h2/ping.rs','fork ownership')
    check(struct.unpack('<QII',raw(0x645ad50,16))==(39,398,27),'source location')
    check(raw(0x6210cd,31)==b'keep_alive expects last_read_at','missing message')
    check(raw(0x94a2c1,40)==b'overflow when adding duration to instant','overflow message')
    cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    ins=list(cs.disasm(body,START));check(sum(x.size for x in ins)==162,'complete decoding')
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==2:
            check(START<=i.operands[0].imm<END,'internal branch')
    for site in [0x2e8311c,0x2e83400]:
        call=raw(site,5)
        check(call[0]==0xe8 and site+5+struct.unpack('<i',call[1:])[0]==START,'focused caller xref')
    # Fixtures from the documented target branch partition and unbounded arithmetic.
    # This is an instruction-derived oracle, not captured-code execution.
    billion=10**9;lo=-(1<<63);hi=(1<<63)-1
    def oracle(x):
        phase,busy,allow,seconds,nanos,pending,last_s,last_n=x
        if (phase==0 and busy!=0 and allow==0) or (phase!=0 and (phase==1 or pending!=billion)):
            return (phase,0,0,0)
        if last_n==billion:return (1,2,0,0)
        total_s=last_s+seconds
        if not lo<=total_s<=hi:return (1,3,0,0)
        total_n=(last_n+nanos)&0xffffffff
        if total_n>=billion:total_n-=billion;total_s+=1
        if total_s>hi:return (1,3,0,0)
        return (1,1,total_s,total_n)
    cases=[]
    for phase in range(256):
        for busy in [0,1,255]:
            for allow in [0,1,255]:
                for pending in [0,billion-1,billion,billion+1]:
                    cases.append((phase,busy,allow,7,999999999,pending,-2,1))
    for phase in [0,1,2,255]:
        for seconds in [0,1,(1<<63)-1,1<<63,(1<<64)-1]:
            for last_s in [lo,lo+1,-1,0,1,hi-1,hi]:
                for nanos in [0,1,billion-1]:
                    for last_n in [0,1,billion-1,billion]:
                        cases.append((phase,0,0,seconds,nanos,billion,last_s,last_n))
    # Raw ABI stress outside well-formed Duration invariants, not valid Rust Duration values.
    for nanos in [billion,billion+1,0xffffffff]:
        for last_n in [billion+1,0xffffffff]:cases.append((2,0,0,0,nanos,billion,0,last_n))
    random.seed(33)
    for _ in range(1000):
        cases.append((random.choice([0,1,2]),0,0,random.getrandbits(64),random.randrange(billion),billion,
                      random.randrange(lo,hi+1),random.randrange(billion)))
    semantic_controls=0
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        td=pathlib.Path(td)
        objs=[]
        for name in ['a','b']:
            obj=td/(name+'.o')
            run(['rustc','+1.95.0','--edition=2021','--crate-name','helper','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort',str(P/'helper.rs'),'-o',str(obj)])
            objs.append(obj.read_bytes())
        check(objs[0]==objs[1],'deterministic object builds')
        ce=ELFFile(io.BytesIO(objs[0]));cb=ce.get_section_by_name('.text.rearm').data()
        check(len(cb)==len(body),'candidate extent')
        masks=[(i.address-START+i.disp_offset,i.disp_size) for i in ins if i.disp_size and any(o.type==3 and i.reg_name(o.mem.base)=='rip' for o in i.operands)]
        # Only actual candidate relocation spans corresponding to target RIP operands.
        rs=ce.get_section_by_name('.rela.text.rearm')
        symbols=ce.get_section(rs['sh_link'])
        names={r['r_offset']:symbols.get_symbol(r['r_info_sym']).name for r in rs.iter_relocations()}
        check(names[108]=='reset_timer' and names[133]==names[158]=='fail','candidate external call roles')
        check(sorted(r['r_offset'] for r in rs.iter_relocations())==sorted(o for o,n in masks),'relocation mask spans')
        tb=bytearray(body);sb=bytearray(cb)
        for o,n in masks:tb[o:o+n]=bytes(n);sb[o:o+n]=bytes(n)
        comparison={'target_extent':len(body),'candidate_extent':len(cb),'raw_equal':body==cb,
          'relocation_normalized_equal':tb==sb,'masks':[list(m) for m in masks],
          'unmasked_mismatch_offsets':[i for i,(a,b) in enumerate(zip(tb,sb)) if a!=b],
          'candidate_hex':cb.hex(),'two_objects_equal':True,
          'candidate_sha256':hashlib.sha256(cb).hexdigest()}
        check(comparison==json.loads((P/'comparison.json').read_text(encoding="utf-8")),'retained comparison')
        exe=td/'driver'
        run(['rustc','+1.95.0','--edition=2021','-C','opt-level=3',str(P/'driver.rs'),'-o',str(exe)])
        output=run([str(exe)],input=''.join(' '.join(map(str,x))+'\n' for x in cases))
        got=[tuple(map(int,x.split())) for x in output.splitlines()]
        check(len(got)==len(cases),'case count')
        for i,(x,y) in enumerate(zip(cases,got)):check(y==oracle(x),f'case {i}: {x}: {y} != {oracle(x)}')
        mutations=[('state.phase == 1','state.phase == 2'),
                   ('if nanos >= 1_000_000_000','if nanos > 1_000_000_000'),
                   ('state.phase = 1;','state.phase = 0;')]
        original=(P/'helper.rs').read_text(encoding="utf-8")
        for number,(old,new) in enumerate(mutations):
            check(old in original,'mutation anchor')
            (td/'mutant.rs').write_text(original.replace(old,new), encoding="utf-8")
            (td/'mutdriver.rs').write_text((P/'driver.rs').read_text(encoding="utf-8").replace('mod helper;','#[path="mutant.rs"] mod helper;'), encoding="utf-8")
            mexe=td/f'mutant{number}'
            run(['rustc','+1.95.0','--edition=2021','-C','opt-level=3',str(td/'mutdriver.rs'),'-o',str(mexe)])
            mutated=run([str(mexe)],input=''.join(' '.join(map(str,x))+'\n' for x in cases))
            check(mutated!=output,'semantic mutation escaped fixture set')
            semantic_controls+=1
    print(json.dumps({'target_sha256':SHA,'static_fde':[hex(START),hex(END)],'rust_cases':len(cases),
        'outcomes':{str(k):sum(y[1]==k for y in got) for k in range(4)},'rejected_byte_or_extent_controls':negative,'rejected_rust_semantic_mutants':semantic_controls,
        'two_objects_equal':True,'raw_equal':comparison['raw_equal'],'relocation_normalized_equal':comparison['relocation_normalized_equal'],
        'unmasked_mismatch_offsets':comparison['unmasked_mismatch_offsets'],'captured_code_executed':False},indent=2))
if __name__=='__main__':main()
