#!/usr/bin/env python3
"""Offline target parsing and source-built checks; never executes target code."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
sys.path.insert(0, 'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
P = Path(__file__).resolve().parent
ROOT = Path.cwd()
W = ROOT / 'work/w6-key-separators'; W.mkdir(parents=True, exist_ok=True)
SRC = ROOT / 'src/node115-db/src/block_reader/key_separator.rs'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FUNCTIONS = [('short_successor',0x61bd990,0x61bd9d9,0x64d70e0),
             ('shortest_separator',0x61bd9e0,0x61bdaa1,0x64d70d8),
             ('reverse_shortest_separator',0x61bdab0,0x61bdb1b,0x64d71f8)]
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output([str(x) for x in args], stderr=subprocess.STDOUT).decode()
def instructions(md, raw, start):
    ins = list(md.disasm(raw,start)); assert sum(i.size for i in ins)==len(raw)
    boundaries = {i.address for i in ins}
    edges=[]
    for i in ins:
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            dest = i.operands[0].imm if i.operands[0].type == X86_OP_IMM else None
            internal = dest is not None and start <= dest < start+len(raw)
            if internal: assert dest in boundaries
            edges.append([hex(i.address),i.mnemonic,i.op_str,internal])
    return ins,edges

def main():
    data=Path('artifacts/node/115/hl-node').read_bytes(); assert sha(data)==DIGEST
    sections,index=unwind_index(data); _,fdes=eh_frame_records(data,sections)
    pairs={(r['start'],r['fde']) for r in index}
    bounds={r['start']:r for r in fdes if (r['start'],r['fde']) in pairs}
    elf=ELFFile(io.BytesIO(data)); relas=list(elf.get_section_by_name('.rela.dyn').iter_relocations())
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    targets=[]; assembly=[]
    for name,start,end,slot in FUNCTIONS:
        fde=bounds[start]; assert fde['end']==end
        raw=read_va(data,start,end-start); ins,edges=instructions(md,raw,start)
        owned=[r for r in relas if r['r_offset']==slot]
        assert len(owned)==1 and owned[0]['r_info_type']==8 and owned[0]['r_addend']==start
        inside=[dict(r.entry) for r in relas if start<=r['r_offset']<end]; assert not inside
        external=[e for e in edges if not e[3]]
        assert all(e[1]=='jmp' and e[2]=='0x63f0ff0' for e in external)
        targets.append(dict(name=name,start=hex(start),end=hex(end),fde_file_offset=hex(fde['fde']),
            bytes=len(raw),sha256=sha(raw),body_hex=raw.hex(),edges=edges,
            vtable_relocation=dict(slot=hex(slot),type='R_X86_64_RELATIVE',addend=hex(start)),body_dynamic_relocations=inside))
        assembly += [f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    # Resolve the only target helper via the PLT's RIP-relative GOT jump.
    plt=list(md.disasm(read_va(data,0x63f0ff0,16),0x63f0ff0))
    jump=next(i for i in plt if i.mnemonic=='jmp')
    got=jump.address+jump.size+jump.operands[0].mem.disp
    rela_plt=elf.get_section_by_name('.rela.plt'); symtab=elf.get_section(rela_plt['sh_link'])
    helper=next(r for r in rela_plt.iter_relocations() if r['r_offset']==got)
    helper_name=symtab.get_symbol(helper['r_info_sym']).name
    assert '6resizeEmc' in helper_name
    flags=['--edition','2024','--crate-type','lib','--crate-name','storage_separator_recovery','-C','opt-level=3','-C','panic=abort','--emit=obj']
    for n in [1,2]: run(['rustc',SRC.relative_to(ROOT),*flags,'-o',W/f'candidate{n}.o'])
    assert (W/'candidate1.o').read_bytes()==(W/'candidate2.o').read_bytes()
    obj=ELFFile(io.BytesIO((W/'candidate1.o').read_bytes())); symbols=obj.get_section_by_name('.symtab')
    comparisons=[]
    for name,start,end,_ in FUNCTIONS:
        syms=[s for s in symbols.iter_symbols() if s['st_info']['type']=='STT_FUNC' and f'{len(name)}{name}' in s.name]
        assert len(syms)==1,(name,[s.name for s in syms])
        sym=syms[0]; sec=obj.get_section(sym['st_shndx']); offset=sym['st_value']; raw=sec.data()[offset:offset+sym['st_size']]
        _,edges=instructions(md,raw,offset)
        relocations=[]
        for rs in obj.iter_sections():
            if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
                rsym=obj.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    if offset<=r['r_offset']<offset+len(raw):
                        relocations.append(dict(offset=r['r_offset']-offset,type=r['r_info_type'],addend=r['r_addend'],symbol=rsym.get_symbol(r['r_info_sym']).name,section=(obj.get_section(rsym.get_symbol(r['r_info_sym'])['st_shndx']).name if isinstance(rsym.get_symbol(r['r_info_sym'])['st_shndx'],int) else None)))
        target=read_va(data,start,end-start)
        comparisons.append(dict(name=name,source_symbol=sym.name,source_bytes=len(raw),source_sha256=sha(raw),source_body_hex=raw.hex(),target_bytes=len(target),target_sha256=sha(target),raw_equal=raw==target,mode='extent-mismatch' if len(raw)!=len(target) else 'raw',source_relocations=relocations,source_control_transfers=edges))
    record=dict(target_sha256=DIGEST,source_sha256=sha(SRC.read_bytes()),rustc=run(['rustc','--version']).strip(),flags=flags,
        repeated_object_sha256=sha((W/'candidate1.o').read_bytes()),functions=targets,comparisons=comparisons,
        target_helper=dict(plt='0x63f0ff0',got=hex(got),symbol=helper_name),normalization='none',captured_execution=False)
    output=json.dumps(record,indent=2)+'\n'
    if '--record' in sys.argv:
        (P/'observations.json').write_text(output, encoding="utf-8"); (P/'target.asm').write_text('\n'.join(assembly)+'\n', encoding="utf-8")
    else:
        assert (P/'observations.json').read_text(encoding="utf-8")==output
        assert (P/'target.asm').read_text(encoding="utf-8")=='\n'.join(assembly)+'\n'
    for opt in ['0','3']:
        executable=W/f'checks-{opt}'
        run(['rustc','--edition','2024','--test',P/'checks.rs','-C',f'opt-level={opt}','-C','overflow-checks=yes','-o',executable])
        print(run([executable]).strip())
    text=SRC.read_text(encoding="utf-8")
    mutations=[('successor-ff','byte != u8::MAX','byte != 254'),
      ('limit-equality','+ 1 < u16::from(limit[at])','+ 1 <= u16::from(limit[at])'),
      ('limit-suffix','at + 1 < limit.len()','at + 1 > limit.len()'),
      ('forward-order','key[at] >= limit[at]','key[at] <= limit[at]'),
      ('reverse-order','key[at] > limit[at]','key[at] < limit[at]'),
      ('tail-ff','byte != u8::MAX','byte == u8::MAX')]
    for name,old,new in mutations:
        assert old in text
        mutated=W/'mutant.rs'; mutated.write_text(text.replace(old,new), encoding="utf-8")
        harness=W/'mutant-checks.rs'; harness.write_text((P/'checks.rs').read_text(encoding="utf-8").replace('../../../src/node115-db/src/block_reader/key_separator.rs',str(mutated)), encoding="utf-8")
        executable=W/'mutant-test'
        run(['rustc','--edition','2024','--test',harness,'-C','opt-level=3','-C','overflow-checks=yes','-o',executable])
        result=subprocess.run([str(executable)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (W/f'{name}.log').write_bytes(result.stdout); assert result.returncode!=0,name
    print('PASS: 3 complete target FDEs; vtable/PLT relocation resolution; 2 identical compiler objects; debug/optimized cases; 6 compiled mutants rejected')
    for c in comparisons: print(c['name'],c['source_bytes'],'Rust bytes /',c['target_bytes'],'target bytes;',c['mode'],'raw_equal=',c['raw_equal'])
if __name__=='__main__': main()
