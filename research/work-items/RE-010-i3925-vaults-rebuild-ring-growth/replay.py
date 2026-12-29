#!/usr/bin/env python3
"""Offline static inspection and tests of authored Rust; no target execution."""
import hashlib, importlib.util, io, json, os, platform, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker30/ring-growth'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = ROOT / 'src/node115-vault-redistribution/ring_growth.rs'
TEST = ROOT / 'src/node115-vault-redistribution/tests/ring_growth.rs'
def require(ok, why):
    if not ok: raise ValueError(why)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p = subprocess.run(args, cwd=ROOT, env={**os.environ, 'CARGO_BUILD_JOBS':'2'}, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p
FACTS = {
 0x455e078:('mov','r14, qword ptr [rdi]'),
 0x455e081:('mov','rsi, qword ptr [rbx + 0x10]'),
 0x455e085:('mov','rdx, qword ptr [rbx + 0x18]'),
 0x455e08c:('sub','rax, rdx'),
 0x455e08f:('cmp','rsi, rax'),
 0x455e092:('jbe','0x455e0e5'),
 0x455e094:('mov','r15, qword ptr [rbx]'),
 0x455e09a:('sub','rax, rsi'),
 0x455e09d:('sub','rdx, rax'),
 0x455e0a0:('cmp','rax, rdx'),
 0x455e0a3:('setbe','cl'),
 0x455e0a9:('sub','rdi, r14'),
 0x455e0ac:('cmp','rdi, rdx'),
 0x455e0af:('setb','dil'),
 0x455e0b3:('or','dil, cl'),
 0x455e0ba:('jne','0x455e0eb'),
 0x455e0bc:('sub','r15, rax'),
 0x455e0c3:('shl','rsi, 5'),
 0x455e0cd:('shl','rdi, 5'),
 0x455e0d4:('shl','rax, 5'),
 0x455e0e1:('mov','qword ptr [rbx + 0x10], r15'),
 0x455e0ef:('shl','r14, 5'),
 0x455e0f6:('shl','rdx, 5'),
 0x43bbe2d:('lea','rax, [rsi + rsi]'),
 0x43bbe31:('cmp','rax, 5'),
 0x43bbe35:('mov','r14d, 4'),
 0x43bbe3b:('cmovae','r14, rax'),
 0x43bbe46:('mov','r8d, 8'),
 0x43bbe4c:('mov','r9d, 0x20'),
 0x43bbe55:('call','0x43bd550'),
 0x43bbe5a:('cmp','dword ptr [rsp], 1'),
 0x43bbe5e:('je','0x43bbe74'),
 0x43bbe65:('mov','qword ptr [rbx + 8], rax'),
 0x43bbe69:('mov','qword ptr [rbx], r14'),
 0x43bd564:('mul','rcx'),
 0x43bd56a:('seto','al'),
 0x43bd56d:('movabs','rcx, 0x8000000000000000'),
 0x43bd577:('sub','rcx, r15'),
 0x43bd57a:('cmp','r14, rcx'),
 0x43bd57d:('seta','cl'),
 0x43bd580:('or','cl, al'),
 0x43bd607:('test','rax, rax'),
 0x43bd61a:('mov','qword ptr [rbx + 8], rax'),
 0x43bd623:('xor','r12d, r12d'),
 0x43bd62a:('mov','qword ptr [rbx], r12'),
}
def check(facts, bindings):
    for a, value in FACTS.items(): require(facts.get(a)==value, 'instruction '+hex(a))
    for slot, target in {0x64eabf8:0x455e070,0x64e67d0:0x43bbe20}.items():
        require(bindings.get(slot)==(8,target), 'RELATIVE binding '+hex(slot))
    require(bindings.get(0x64df568)==(6,'memmove'),'memmove binding')
    require(bindings.get(0x64df508)==(6,'memcpy'),'memcpy binding')

def static():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(data)==PIN,'target digest')
    helper=ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py'
    s=importlib.util.spec_from_file_location('elf_support',helper); m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
    image=m.Image(data); rel=image.relocs(); _,fdes=m.eh_frame_records(data,image.sections)
    elf=ELFFile(io.BytesIO(data)); symbols=elf.get_section_by_name('.dynsym')
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);decoder.detail=True
    bodies=[]; facts={}; edges=[]; bindings={}; slots=set([0x64eabf8,0x64e67d0])
    for start,end in [(0x455e070,0x455e108),(0x43bbe20,0x43bbe84),(0x43bd550,0x43bd639)]:
        require(any(f['start']==start and f['end']==end for f in fdes),'FDE extent')
        body=image.get(start,end-start); ins=list(decoder.disasm(body,start))
        require(sum(i.size for i in ins)==len(body),'full decode')
        boundaries={i.address for i in ins}
        for i in ins:
            facts[i.address]=(i.mnemonic,i.op_str)
            if not (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)):continue
            op=i.operands[0]
            if op.type==X86_OP_IMM:
                if i.group(capstone.CS_GRP_JUMP): require(op.imm in boundaries,'internal CFG boundary')
                edges.append([hex(i.address),i.mnemonic,hex(op.imm)])
            else:
                require(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP,'external edge form')
                slot=i.address+i.size+op.mem.disp;slots.add(slot)
                edges.append([hex(i.address),i.mnemonic,hex(slot)])
        bodies.append({'start':hex(start),'end':hex(end),'bytes':len(body),'sha256':sha(body),
          'rows':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins]})
    records=[]
    for slot in sorted(slots):
        info,addend,*_=rel[slot];kind=info&0xffffffff
        name=symbols.get_symbol(info>>32).name if info>>32 else None
        bindings[slot]=(kind,addend if kind==8 else name)
        records.append({'slot':hex(slot),'kind':kind,'addend':hex(addend),'symbol':name})
    check(facts,bindings); controls=[]
    caller = next(decoder.disasm(image.get(0x4546ca9,6),0x4546ca9))
    require(caller.mnemonic=='call' and caller.operands[0].type==X86_OP_MEM and caller.operands[0].mem.base==X86_REG_RIP, 'insertion call form')
    require(caller.address+caller.size+caller.operands[0].mem.disp==0x64eabf8, 'insertion growth xref')
    require(any(f['start']==0x4546c80 and f['end']==0x4546d7e for f in fdes),'insertion caller FDE')
    for address in FACTS:
        damaged=facts.copy(); damaged[address]=('invalid','')
        try:check(damaged,bindings)
        except ValueError: controls.append('instruction '+hex(address))
        else:raise ValueError('missed instruction control')
    for slot in [0x64eabf8,0x64e67d0,0x64df568,0x64df508]:
        damaged=bindings.copy();damaged[slot]=(0,0)
        try:check(facts,damaged)
        except ValueError:controls.append('binding '+hex(slot))
        else:raise ValueError('missed binding control')
    return {'target_sha256':PIN,'python':platform.python_version(),'capstone':capstone.__version__,
      'helper_sha256':sha(helper.read_bytes()),'insertion_xref':[hex(caller.address),caller.bytes.hex(),caller.mnemonic,caller.op_str],'bodies':bodies,'edges':edges,'relocations':records,
      'facts':len(FACTS),'rejected_controls':controls}

def compile_and_test():
    WORK.mkdir(parents=True,exist_ok=True)
    version=run(['rustc','--version','--verbose']);require(version.returncode==0,'rustc version')
    require('release: 1.95.0\n' in version.stdout,'pinned rustc')
    flags=['--crate-name','vault_ring_growth','--crate-type=lib','--edition=2021','--emit=obj','-C','opt-level=3','-C','codegen-units=1']
    objects=[]
    for n in range(2):
        path=WORK/f'growth-{n}.o';p=run(['rustc',str(SOURCE.relative_to(ROOT)),*flags,'-o',str(path)])
        require(p.returncode==0,p.stdout);objects.append(path.read_bytes())
    require(objects[0]==objects[1],'two independent object builds')
    elf=ELFFile(io.BytesIO(objects[0])); syms=elf.get_section_by_name('.symtab'); functions=[]
    for sym in syms.iter_symbols():
        if sym['st_info']['type']!='STT_FUNC':continue
        section=elf.get_section(sym['st_shndx']);body=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        relocations=[]
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);decoder.detail=True
        decoded=list(decoder.disasm(body,0))
        require(sum(i.size for i in decoded)==len(body),'compiler decode')
        for rs in elf.iter_sections():
            if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
                table=elf.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    dest=table.get_symbol(r['r_info_sym'])
                    site=[i for i in decoded if i.address+i.disp_offset==r['r_offset'] and i.disp_size==4]
                    require(len(site)==1,'compiler relocation instruction')
                    site=site[0]
                    require(r['r_info_type'] in [2,9] and r['r_addend']==-4,'compiler relocation kind/addend')
                    require(any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in site.operands),'RIP relocation operand')
                    target_section=elf.get_section(dest['st_shndx']) if isinstance(dest['st_shndx'],int) else None
                    relocations.append({'offset':r['r_offset'],'kind':r['r_info_type'],'addend':r['r_addend'],
                      'symbol':dest.name,'symbol_value':dest['st_value'],'section':str(dest['st_shndx']),
                      'section_sha256':sha(target_section.data()) if target_section else None,
                      'instruction':[hex(site.address),site.bytes.hex(),site.mnemonic,site.op_str]})
        functions.append({'symbol':sym.name,'bytes':len(body),'sha256':sha(body),'relocations':relocations})
    for release in [False,True]:
        command=['cargo','test','--offline','--locked','--manifest-path','src/node115-vault-redistribution/Cargo.toml']+(['--release'] if release else [])
        p=run(command);(WORK/('release.log' if release else 'debug.log')).write_text(p.stdout, encoding="utf-8")
        require(p.returncode==0,p.stdout)
    source=SOURCE.read_text(encoding="utf-8")
    test=TEST.read_text(encoding="utf-8").replace('../ring_growth.rs','ring_growth.rs').replace('../ring.rs',str(ROOT/'src/node115-vault-redistribution/ring.rs'))
    mutations={
      'tie_high_to_low':('if high <= low ||','if high < low ||'),
      'minimum_capacity_two':('.max(4)','.max(2)'),
      'omit_last_byte':('slots.copy_within(plan.source..plan.source + plan.count, plan.destination);',
         'for i in 0..plan.count { let row = slots[plan.source+i]; slots[plan.destination+i][..31].copy_from_slice(&row[..31]); }'),
      'capacity_limit_plus_one':('if grown > MAX_ROWS {','if grown > MAX_ROWS + 1 {'),
    }
    controls={}
    for name,(old,new) in mutations.items():
        require(source.count(old)==1,'mutation anchor '+name)
        path=WORK/name;path.mkdir(exist_ok=True)
        (path/'ring_growth.rs').write_text(source.replace(old,new), encoding="utf-8");(path/'test.rs').write_text(test, encoding="utf-8")
        p=run(['rustc','--edition=2021','--test',str(path/'test.rs'),'-o',str(path/'tests')]);require(p.returncode==0,p.stdout)
        p=run([str(path/'tests')]);(path/'result.log').write_text(p.stdout, encoding="utf-8")
        require(p.returncode!=0 and 'FAILED' in p.stdout,'mutation survived '+name)
        controls[name]=p.returncode
    return objects[0], {'rustc':version.stdout,'flags':flags,'source_sha256':sha(SOURCE.read_bytes()),
      'test_sha256':sha(TEST.read_bytes()),'insertion_source_sha256':sha((ROOT/'src/node115-vault-redistribution/ring.rs').read_bytes()),'object_sha256':sha(objects[0]),'two_builds_equal':True,
      'functions':functions,'comparison':'ABI-different projections; no byte identity or normalization claimed',
      'cargo_debug_release':'pass','rejected_rust_mutants':controls}

def main():
    result=static();obj,compiled=compile_and_test();result['compiler']=compiled
    encoded=json.dumps(result,indent=2)+'\n'
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(encoded, encoding="utf-8");(HERE/'compiler-object.bin').write_bytes(obj)
    else:
        require((HERE/'observations.json').read_text(encoding="utf-8")==encoded,'retained evidence equality')
        require((HERE/'compiler-object.bin').read_bytes()==obj,'retained compiler object equality')
    print(json.dumps({'static_facts':result['facts'],'static_controls':len(result['rejected_controls']),
      'native_body_bytes':[b['bytes'] for b in result['bodies']],
      'compiler_body_bytes':[f['bytes'] for f in compiled['functions']],
      'rust_mutants':compiled['rejected_rust_mutants'],'debug_release':'passed','two_builds_equal':True},indent=2))
if __name__=='__main__':main()
