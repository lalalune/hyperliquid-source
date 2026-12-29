#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline replay: reads target data, executes only independently authored Rust."""
import hashlib, io, json, random, struct, subprocess, tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
START=0x2e7bfc0
SLOT=0x64df4a0
MASK=(1<<64)-1
DEC=Cs(CS_ARCH_X86,CS_MODE_64); DEC.detail=True

def check(ok, why):
    if not ok: raise AssertionError(why)

def verify_record(x):
    check(x['sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301','artifact identity')
    for r in x['ranges']:
        check(hashlib.sha256(bytes.fromhex(r['hex'])).hexdigest()==r['sha256'],'range digest')
    for r in x['fdes']:
        b=bytes.fromhex(r['hex']); c=bytes.fromhex(r['cie']['hex'])
        check(len(b)==4+int.from_bytes(b[:4],'little'),'FDE record length')
        check(r['va']+4-int.from_bytes(b[4:8],'little')==r['cie']['va'],'CIE reference')
        check(c[8:12] in (b'\x01zR\0',b'\x01zPL'),'CIE augmentation')
        check(r['va']+8+int.from_bytes(b[8:12],'little',signed=True)==r['start'],'FDE start')
        check(int.from_bytes(b[12:16],'little')==r['length'],'FDE extent')
    check([(r['start'],r['length']) for r in x['fdes']]==[(START,52),(0x2e7c100,5385)],'focused boundaries')
    rel={r['r_offset']:r for r in x['relative_relocations']}
    check(rel[SLOT]['r_info_type']==8 and rel[SLOT]['r_addend']==0x635de30,'release target')
    check(rel[0x645a110]['r_addend']==0x448bd0,'source path relocation')
    ranges={r['va']:bytes.fromhex(r['hex']) for r in x['ranges']}
    check(ranges[0x448bd0]==b'z_forks/hyper-fork/src/client/connect/http.rs','fork provenance')
    check(struct.unpack('<QII',ranges[0x645a110][8:])==(45,494,21),'panic Location')
    calls=[i for i in DEC.disasm(ranges[0x2e7d516],0x2e7d516) if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==START]
    check([i.address for i in calls]==[0x2e7d52e,0x2e7d54c],'connector callers')
    return ranges[START]

def compare(target,candidate):
    check(len(target)==len(candidate)==52,'full extent')
    a=bytearray(target); b=bytearray(candidate)
    for off in (25,46):
        check(START+off+4+int.from_bytes(a[off:off+4],'little',signed=True)==SLOT,'resolved call slot')
        a[off:off+4]=b'\0'*4; b[off:off+4]=b'\0'*4
    check(a==b,'relocation-normalized body')

# Deliberately limited instruction interpreter. No captured instruction is run
# by the CPU. Memory reads outside the fixture or synthetic stack fail closed.
def interpret(body,words):
    instructions={i.address:i for i in DEC.disasm(body,START)}
    check(sum(i.size for i in instructions.values())==len(body),'complete decoding')
    regs={'rdi':0x10000,'rsp':0x20000,'rbx':0x123456789,'rsi':0,'rdx':0}
    memory={0x10000+i*8:v for i,v in enumerate(words)}
    stack=[]; trace=[]; zero=False; pc=START
    def name(i,o):
        n=i.reg_name(o.reg); return {'edx':'rdx'}.get(n,n)
    def get(i,o):
        if o.type==X86_OP_REG:return regs[name(i,o)]
        if o.type==X86_OP_IMM:return o.imm
        check(o.type==X86_OP_MEM and not o.mem.index,'supported address')
        base=i.reg_name(o.mem.base)
        addr=(i.address+i.size if base=='rip' else regs[base])+o.mem.disp
        if base=='rip':return addr
        check(addr in memory,'bounded memory read')
        return memory[addr]
    def put(i,o,v):
        check(o.type==X86_OP_REG,'register destination')
        regs[name(i,o)]=v & ((1<<(o.size*8))-1)
    def finish():
        check(not stack and regs['rbx']==0x123456789 and regs['rsp']==0x20000,'callee saved state')
        return trace
    for _ in range(50):
        check(pc in instructions,'instruction boundary'); i=instructions[pc]; pc+=i.size; op=i.operands
        if i.mnemonic=='push': stack.append(get(i,op[0]));regs['rsp']-=8
        elif i.mnemonic=='pop': put(i,op[0],stack.pop());regs['rsp']+=8
        elif i.mnemonic=='mov':put(i,op[0],get(i,op[1]))
        elif i.mnemonic=='test':zero=(get(i,op[0]) & get(i,op[1]))==0
        elif i.mnemonic=='xor':put(i,op[0],get(i,op[0])^get(i,op[1]))
        elif i.mnemonic=='shl':put(i,op[0],get(i,op[0])<<(get(i,op[1])&63))
        elif i.mnemonic in ('je','jne'):
            if zero==(i.mnemonic=='je'):pc=get(i,op[0])
        elif i.mnemonic in ('call','jmp'):
            check(get(i,op[0])==SLOT,'only modeled release callback')
            trace.append((regs['rdi'],regs['rsi'],regs['rdx']))
            # Model arbitrary caller-saved clobbers, preserve state memory.
            regs.update(rdi=0xbad0,rsi=0xbad1,rdx=0xbad2)
            if i.mnemonic=='jmp':return finish()
        elif i.mnemonic=='ret':return finish()
        else:raise AssertionError('unsupported instruction '+i.mnemonic)
    raise AssertionError('step limit')

def run(args,**kw):return subprocess.check_output(args,text=True,**kw)
def build(directory,source):
    directory.mkdir(parents=True,exist_ok=True)
    (directory/'helper.rs').write_text(source, encoding="utf-8")
    (directory/'runner.rs').write_text((P/'runner.rs').read_text(encoding="utf-8"), encoding="utf-8")
    flags=['-C','opt-level=3','-C','panic=abort']
    run(['rustc','+1.95.0','--crate-type=lib','--emit=obj',*flags,str(directory/'helper.rs'),'-o',str(directory/'helper.o')])
    with (directory/'helper.o').open('rb') as f:
        e=ELFFile(f); body=e.get_section_by_name('.text.connector_cleanup').data()
        sec=e.get_section_by_name('.rela.text.connector_cleanup'); sym=e.get_section(sec['sh_link'])
        reloc=[(r['r_offset'],r['r_info_type'],r['r_addend'],sym.get_symbol(r['r_info_sym']).name) for r in sec.iter_relocations()]
    check(reloc==[(25,9,-4,'release_block'),(46,9,-4,'release_block')],'compiler relocation provenance')
    run(['rustc','+1.95.0',*flags,str(directory/'runner.rs'),'-o',str(directory/'runner')])
    return body

def main():
    x=json.loads((P/'target.json').read_text(encoding="utf-8")); target=verify_record(x)
    # Optional full-artifact verification when run from the repository root.
    artifact=Path(x['artifact'])
    if artifact.exists():
        check(hashlib.file_digest(artifact.open('rb'),'sha256').hexdigest()==x['sha256'],'full artifact digest')
        with artifact.open('rb') as f:
            e=ELFFile(f)
            def read(va,n):
                for s in e.iter_segments():
                    if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
                        f.seek(s['p_offset']+va-s['p_vaddr']);return f.read(n)
                raise AssertionError('ELF range')
            for r in x['ranges']+x['fdes']+[r['cie'] for r in x['fdes']]:
                b=bytes.fromhex(r['hex']);check(read(r['va'],len(b))==b,'raw target record')
            actual={r['r_offset']:dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in (SLOT,0x645a110)}
            check(all(actual[r['r_offset']]==r for r in x['relative_relocations']),'raw relocations')
        artifact_check='full artifact and focused records verified'
    else:artifact_check='isolated focused records verified; full artifact unavailable'
    rng=random.Random(11533); cases=[]
    boundaries=[0,1,2,15,16,31,32,127,128,4095,4096,(1<<59)-1,1<<59,(1<<63)-1,1<<63,MASK]
    for a in boundaries:
        for b in boundaries:
            w=[rng.getrandbits(64) for _ in range(12)];w[0]=a;w[11]=b;cases.append(w)
    for _ in range(2048):
        w=[rng.getrandbits(64) for _ in range(12)];cases.append(w)
    expected=[interpret(target,w) for w in cases]
    data=''.join(' '.join(map(str,w))+'\n' for w in cases)
    def traces(exe):
        lines=run([str(exe)],input=data).splitlines()
        return [[tuple(map(int,a.split(','))) for a in line.split(';')] if line else [] for line in lines]
    with tempfile.TemporaryDirectory(prefix='cleanup-',dir=P) as tmp:
        tmp=Path(tmp); source=(P/'helper.rs').read_text(encoding="utf-8")
        body=build(tmp/'one',source); body2=build(tmp/'different-path'/'two',source)
        check(body==body2,'two build bodies');compare(target,body)
        check(traces(tmp/'one'/'runner')==expected,'Rust/target call trace differential')
        check(traces(tmp/'different-path'/'two'/'runner')==expected,'second-path Rust differential')
        corruptions=0
        for offset in range(len(target)):
            bad=bytearray(target);bad[offset]^=1
            try:compare(bad,body)
            except AssertionError:corruptions+=1
            else:raise AssertionError('accepted target corruption')
        semantic=0
        for offset,value in [(7,0x50),(16,0x40),(20,4),(12,0x11),(36,0x0e),(40,0x10)]:
            bad=bytearray(target);bad[offset]=value
            try:same=[interpret(bad,w) for w in cases]==expected
            except (AssertionError,KeyError,IndexError):same=False
            check(not same,'semantic corruption undetected');semantic+=1
        # Independently perturb Rust semantics, compile and execute only new code.
        mutants=[source.replace('wrapping_mul(32)','wrapping_mul(16)'),source.replace('*state.add(9)','*state.add(8)'),source.replace('if bytes != 0','if bytes == 0')]
        for i,mutant in enumerate(mutants):
            d=tmp/('mutant'+str(i));d.mkdir();(d/'helper.rs').write_text(mutant, encoding="utf-8");(d/'runner.rs').write_text((P/'runner.rs').read_text(encoding="utf-8"), encoding="utf-8")
            run(['rustc','+1.95.0','-C','opt-level=3','-C','panic=abort',str(d/'runner.rs'),'-o',str(d/'runner')])
            check(traces(d/'runner')!=expected,'Rust semantic mutant')
        output={'artifact_check':artifact_check,'target_sha256':x['sha256'],'target_body_sha256':hashlib.sha256(target).hexdigest(),'candidate_body_sha256':hashlib.sha256(body).hexdigest(),'target_length':len(target),'candidate_length':len(body),'target_hex':target.hex(),'candidate_hex':body.hex(),'raw_equal':target==body,'normalized_equal':True,'normalization':[[25,4],[46,4]],'cases':len(cases),'byte_corruptions_rejected':corruptions,'instruction_mutants_rejected':semantic,'rust_mutants_rejected':len(mutants),'two_path_build_equal':True,'rustc':run(['rustc','+1.95.0','--version']).strip()}
        print(json.dumps(output,indent=2))
if __name__=='__main__':main()
