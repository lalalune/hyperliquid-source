#!/usr/bin/env python3
"""MIT. Static #115 extraction + independent Rust compilation; no target execution."""
import hashlib, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from bole_rate115 import load_image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x1547310,0x15474c1
EXPECTED_CALLS={0x154731d:(0x64e0990,0x1629690),0x154734f:(0x64e0f70,0x15ed960),
    0x15473aa:(0x64e0f78,0x162a9a0),0x1547413:(0x64e0aa0,0x16290d0),
    0x15474b6:(0x64df9f0,0x5c87d50)}
def digest(b): return hashlib.sha256(b).hexdigest()
def check(ok,msg):
    if not ok: raise AssertionError(msg)
def decode(raw):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    ins=list(md.disasm(raw,START))
    check(sum(i.size for i in ins)==len(raw),'incomplete disassembly')
    ips={i.address for i in ins}; edges=[]; calls={}; refs=[]
    for i in ins:
        for o in i.operands:
            if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP:
                slot=i.address+i.size+o.mem.disp; refs.append([hex(i.address),hex(slot)])
                if i.mnemonic=='call': calls[i.address]=slot
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].type==capstone.x86.X86_OP_IMM,'unexpected indirect branch')
            target=i.operands[0].imm; check(target in ips,'branch off instruction boundary')
            edges.append([hex(i.address),hex(target),'taken'])
            if i.mnemonic!='jmp': edges.append([hex(i.address),hex(i.address+i.size),'fallthrough'])
    check(calls=={k:v[0] for k,v in EXPECTED_CALLS.items()},'call binding mismatch')
    rows={i.address:(i.mnemonic,i.op_str) for i in ins}
    required={0x154732b:('jne','0x1547484'),0x15473cf:('jbe','0x1547440'),
        0x15473eb:('jb','0x1547440'),0x154741b:('je','0x1547440'),
        0x1547439:('setl','al'),0x1547462:('setl','al'),0x154746d:('setb','al'),
        0x1547478:('setb','al'),0x15474bc:('jmp','0x1547331')}
    for ip,row in required.items(): check(rows.get(ip)==row,f'CFG/comparison anchor {ip:x}')
    return ins,edges,refs

def object_record(path):
    data=path.read_bytes(); elf=ELFFile(io.BytesIO(data)); syms=elf.get_section_by_name('.symtab')
    sym=syms.get_symbol_by_name('grace_predicate')[0]; sec=elf.get_section(sym['st_shndx'])
    body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]; reloc=[]
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            table=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                reloc.append(dict(offset=r['r_offset'],type=r['r_info_type'],
                    symbol=table.get_symbol(r['r_info_sym']).name,addend=r['r_addend']))
    return body,dict(length=len(body),sha256=digest(body),relocations=reloc)

def main():
    im=load_image(ROOT/'artifacts/node/115/hl-node',SHA)
    check(im.exact_fde(START)==(START,END),'FDE extent')
    off=im.offset(START); raw=im.blob[off:off+END-START]
    ins,edges,refs=decode(raw); rel=im.relative()
    for _,(slot,target) in EXPECTED_CALLS.items(): check(rel[slot]==target,'RELATIVE call referent')
    read=lambda va,n: im.blob[im.offset(va):im.offset(va)+n]
    check(struct.unpack('<d',read(0x4597f8,8))[0]==180.0,'duration constant')
    check(struct.unpack('<iII',read(0x4679d0,12))==(0x7fffd6de,86399,999999999),'fallback words')
    check(rel[0x64f00f0]==0x1567a40 and read(0x64f0100,4)==b'\x03\0\0\0','lazy initializer/state')
    check(rel[0x63fdb30]==0x1543fb0,'Once selected callback')
    # Semantic anchors are attacked below authentication, rather than just
    # asserting a modified image has a different whole-file hash.
    mutants=[(0x154732b,0x84),(0x15473cf,0x72),(0x15473eb,0x76),
        (0x154741b,0x75),(0x1547439+1,0x92),(0x154746d+1,0x9c),
        (0x1547478+1,0x9c),(0x15474bc+1,0x71),(0x154731d+2,0x6e)]
    for ip,byte in mutants:
        b=bytearray(raw); b[ip-START]=byte
        try: decode(b)
        except AssertionError: pass
        else: raise AssertionError(f'accepted target mutation {ip:x}')
    try: im.exact_fde(START+1)
    except Exception: pass
    else: raise AssertionError('interior start accepted')
    raw_text='\n'.join(f'{i.address:08x} {bytes(i.bytes).hex():30s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    (ROOT/'work/i3906-next').mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='grace-',dir=ROOT/'work/i3906-next') as td:
        td=Path(td)
        options=['rustc','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes']
        bodies=[]; builds=[]
        for tag in ['a','b']:
            path=td/(tag+'.o')
            subprocess.run(options+['--crate-type=lib','--emit=obj',str(HERE/'predicate.rs'),'-o',str(path)],check=True,cwd=ROOT)
            body,record=object_record(path); bodies.append(body); builds.append(record)
        check(builds[0]==builds[1] and bodies[0]==bodies[1],'two-build mismatch')
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
        compiled_ins=list(md.disasm(bodies[0],0))
        check(sum(i.size for i in compiled_ins)==len(bodies[0]),'compiled decode coverage')
        compiled_text='\n'.join(f'{i.address:04x} {bytes(i.bytes).hex():30s} {i.mnemonic} {i.op_str}'.rstrip() for i in compiled_ins)+'\n'
        check(struct.pack('<Q',0xffdf3b645a1cac08) not in bodies[0] and
              struct.pack('<Q',0xffbe76c8b4395810) not in bodies[0], 'first guard remains')
        check(struct.pack('<Q',0xffff574000000000) in bodies[0] and
              struct.pack('<Q',0xfffeae7ffffeae81) in bodies[0], 'second guard missing')
        subprocess.run(options+['--test',str(HERE/'tests.rs'),'-o',str(td/'tests')],check=True,cwd=ROOT)
        test=subprocess.run([str(td/'tests'),'--nocapture','--test-threads=1'],text=True,capture_output=True)
        check(test.returncode==0,test.stdout+test.stderr)
        print(test.stdout.strip())
        source=(HERE/'predicate.rs').read_text(encoding="utf-8")
        changes={
            'force_before_clock':('    let now = clock();\n',''),
            'skip_force':('!= 0 {','== 0 {'),
            'guard1_endpoint':('<= 0xffbe76c8b4395810','< 0xffbe76c8b4395810'),
            'guard2_endpoint':('< 0xfffeae7ffffeae81','<= 0xfffeae7ffffeae81'),
            'fallback_fraction':('nanos: 999999999','nanos: 1000000000'),
            'inclusive_equal':('< (deadline.date','<= (deadline.date'),
            'no_saturation':('.min(i64::MAX as u128)','.min(u128::MAX)'),
            'wrong_nanosecond_input':('(total % 1_000_000_000) as i32','0'),
        }
        rejected=[]; undetected=[]
        for name,(old,new) in changes.items():
            check(source.count(old)==1,'mutation location '+name)
            changed=source.replace(old,new)
            if name=='force_before_clock': changed=changed.replace('    let start =','    let now = clock();\n    let start =')
            (td/'predicate.rs').write_text(changed, encoding="utf-8"); (td/'tests.rs').write_text((HERE/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
            subprocess.run(options+['--test',str(td/'tests.rs'),'-o',str(td/'mutant')],check=True,capture_output=True)
            result=subprocess.run([str(td/'mutant'),'--test-threads=1'],capture_output=True)
            (rejected if result.returncode else undetected).append(name)
        # First guard boundary is outside the second guard, hence changing only
        # that endpoint is observationally redundant. Preserve this negative result.
        check(undetected==['guard1_endpoint'],'unexpected undetected mutations '+str(undetected))
        print('Rust mutation controls rejected:',', '.join(rejected))
        print('Expected redundant mutation NOT detected:',', '.join(undetected))
        record=dict(target_sha256=SHA,range=[hex(START),hex(END)],file_offset=hex(off),
            target_body_sha256=digest(raw),target_length=len(raw),instructions=len(ins),
            branch_edges=edges,rip_references=refs,
            call_bindings={hex(k):[hex(v[0]),hex(v[1])] for k,v in EXPECTED_CALLS.items()},
            compiled=builds[0],two_builds_equal=True,raw_equal=bodies[0]==raw,
            comparison='extent-mismatch' if len(bodies[0])!=len(raw) else 'unequal-body',
            normalization_masks=[],aligned_byte_credit=None,
            target_mutations_rejected=len(mutants),rust_mutations_rejected=rejected,
            rust_mutations_undetected=undetected,contract_cases=584)
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
        (HERE/'target-disassembly.txt').write_text(raw_text, encoding="utf-8")
        (HERE/'compiler-disassembly.txt').write_text(compiled_text, encoding="utf-8")
    else:
        check(record==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'saved observation mismatch')
        check(raw_text==(HERE/'target-disassembly.txt').read_text(encoding="utf-8"),'raw disassembly mismatch')
        check(compiled_text==(HERE/'compiler-disassembly.txt').read_text(encoding="utf-8"),'compiler disassembly mismatch')
    print(f"PASS: full target FDE {len(raw)} bytes; Rust {record['compiled']['length']} bytes; {record['comparison']}; no identity credit")
    print('Versions:',sys.version.split()[0],capstone.__version__,subprocess.check_output(['rustc','--version'],text=True).strip())
if __name__=='__main__': main()
