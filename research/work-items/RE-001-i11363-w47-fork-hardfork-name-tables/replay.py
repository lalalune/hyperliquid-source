#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static Rust object/data comparison. Run from repository root; never executes probes."""
import argparse, hashlib, io, json, pathlib, struct, subprocess, sys
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OUT = ROOT / 'work/w47-hardfork'
N = 25
LVA, PVA = 0x940c50, 0x64be9c8
START, END = 0x5bd51a0, 0x5bd5668

def digest(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args, cwd=ROOT, text=True).strip()
def elf(b): return ELFFile(io.BytesIO(b))
def compare(a, b):
    return {'source_size': len(a), 'target_size': len(b),
            'equal_bytes': sum(x == y for x,y in zip(a,b)),
            'mismatches': [{'offset':i,'source':x,'target':y} for i,(x,y) in enumerate(zip(a,b)) if x != y],
            'source_sha256':digest(a), 'target_sha256':digest(b),
            'extent_equal':len(a)==len(b)}
def same(a,b): return len(a)==len(b) and a==b

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    blob=TARGET.read_bytes();assert digest(blob)==SHA
    e=elf(blob)
    def section(va,n):
        matches=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size'] and s['sh_addr']]
        assert len(matches)==1
        return matches[0]
    def read(va,n):
        s=section(va,n);off=s['sh_offset']+va-s['sh_addr'];return blob[off:off+n]
    def coord(va,n):
        s=section(va,n);return {'va':hex(va),'size':n,'section':s.name,'file_offset':hex(s['sh_offset']+va-s['sh_addr'])}
    rel={r['r_offset']:dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    fdes=[x for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)]
    assert any(x['initial_location']==START and x['address_range']==END-START for x in fdes)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    instructions=list(md.disasm(read(START,END-START),START))
    assert sum(i.size for i in instructions)==END-START
    references=[];locations=[]
    for ins in instructions:
        for op in ins.operands:
            if op.type != capstone.x86.X86_OP_MEM or op.mem.base != capstone.x86.X86_REG_RIP: continue
            dest=ins.address+ins.size+op.mem.disp
            if dest in (LVA,PVA):
                references.append({'va':hex(ins.address),'bytes':ins.bytes.hex(),'instruction':ins.mnemonic+' '+ins.op_str,'destination':hex(dest)})
            if dest not in rel or rel[dest]['r_info_type']!=8: continue
            try:
                fn,n,line,col=struct.unpack('<QQII',read(dest,24))
                fn=rel[dest]['r_addend'];path=read(fn,n)
            except (AssertionError,struct.error): continue
            if path.startswith(b'z_forks/reth-ethereum-forks/'):
                locations.append({'instruction_va':hex(ins.address),'instruction_bytes':ins.bytes.hex(),'location':coord(dest,24),'raw':read(dest,24).hex(),'path_va':hex(fn),'path':path.decode(),'line':line,'column':col,'relocation':rel[dest]})
    assert {x['destination'] for x in references}=={hex(LVA),hex(PVA)}
    assert locations, 'missing independent fork Location witness'
    seed=json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"));assert seed['binary_sha256']==SHA
    OUT.mkdir(parents=True,exist_ok=True)
    flags=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes']
    commands=[]
    for suffix,extra in [('a',['-C','relocation-model=static']),('b',['-C','relocation-model=static']),('pic',[])]:
        command=['rustc',*flags,*extra,str(P.relative_to(ROOT)/'model.rs'),'-o',str(OUT.relative_to(ROOT)/f'{suffix}.o')]
        run(command);commands.append(command)
    a=(OUT/'a.o').read_bytes();assert a==(OUT/'b.o').read_bytes()
    o=elf(a);ls=o.get_section_by_name('.rodata..Lswitch.table.fork_name');ps=o.get_section_by_name('.rodata..Lswitch.table.fork_name.1')
    assert ls['sh_size']==ps['sh_size']==N*8
    rs=o.get_section_by_name('.rela'+ps.name);syms=o.get_section(rs['sh_link']);ors=list(rs.iter_relocations())
    assert len(ors)==N and [r['r_offset'] for r in ors]==list(range(0,N*8,8))
    lens=ls.data();tlens=read(LVA,N*8);ptrs=ps.data();tptrs=read(PVA,N*8)
    assert same(lens,tlens)
    assert not any(LVA <= addr < LVA+N*8 for addr in rel)
    rows=[];raw=bytearray();compiled=bytearray();coverage=set();controls=0
    for i,r in enumerate(ors):
        assert r['r_info_type']==1 # R_X86_64_64
        sym=syms.get_symbol(r['r_info_sym']);ss=o.get_section(sym['st_shndx'])
        off=sym['st_value']+r['r_addend'];n=struct.unpack_from('<Q',lens,8*i)[0]
        sb=ss.data()[off:off+n];tr=rel[PVA+8*i]
        assert tr['r_info_type']==8 and tr['r_info_sym']==0 # R_X86_64_RELATIVE
        dest=tr['r_addend'];tb=read(dest,n);assert same(sb,tb)
        assert len(sb)==n and n>0
        coverage.update(range(dest,dest+n));compiled.extend(sb);raw.extend(tb)
        for j in range(n):
            mutant=bytearray(sb);mutant[j]^=1;assert not same(mutant,tb);controls+=1
        # Relocation binding control: compare the same destination shifted by one byte.
        assert not same(sb,read(dest+1,n))
        rows.append({'index':i,'name':sb.decode(),'length':n,'source_section':ss.name,'source_offset':off,
                     'source_relocation':dict(r.entry),'source_symbol':sym.name,'source_symbol_value':sym['st_value'],
                     'target':coord(dest,n),'target_relocation':tr,'raw_equal_bytes':n,
                     'bytes_hex':tb.hex()})
    assert len(coverage)==len(raw) # no overlapping strings double counted
    for j in range(len(lens)):
        mutant=bytearray(lens);mutant[j]^=1;assert not same(mutant,tlens)
    assert not same(lens[:-1],tlens) and not same(lens+b'\0',tlens)
    assert not same(ptrs[:-1],tptrs) and not same(ptrs+b'\0',tptrs)
    # Equal-length row swap must fail name/relocation closure even though lengths are unchanged.
    assert rows[0]['length']==rows[8]['length'] and rows[0]['bytes_hex']!=rows[8]['bytes_hex']
    pic=elf((OUT/'pic.o').read_bytes());picps=pic.get_section_by_name('.rodata..Lswitch.table.fork_name.1.rel')
    assert picps['sh_size']==100
    picrs=pic.get_section_by_name('.rela'+picps.name); picsyms=pic.get_section(picrs['sh_link'])
    pic_relocations=[dict(r.entry, symbol=picsyms.get_symbol(r['r_info_sym']).name) for r in picrs.iter_relocations()]
    assert len(pic_relocations)==25
    assert sorted(addr for addr in rel if PVA<=addr<PVA+200)==list(range(PVA,PVA+200,8))
    result={
        'task':'RE-001 #11363 #3929','target_sha256':SHA,'authored_model_sha256':digest((P/'model.rs').read_bytes()),
        'tools':{'rustc':run(['rustc','-Vv']),'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__,'objdump':run(['objdump','--version']).splitlines()[0]},
        'commands':commands,'two_build_object_sha256':digest(a),'two_build_identical':True,
        'seed_items':len(seed['items']),
        'owner':{'fde_start':hex(START),'fde_end':hex(END),'fde_sha256':digest(read(START,END-START)),'table_references':references,'fork_location_witnesses':locations},
        'length_table':{'target':coord(LVA,200),'source_section':ls.name,'comparison':compare(lens,tlens),'target_hex':tlens.hex(),'relocations':[]},
        'pointer_table':{'target':coord(PVA,200),'source_section':ps.name,'raw_comparison':compare(ptrs,tptrs),'source_hex':ptrs.hex(),'target_hex':tptrs.hex(),'compiler_relocations':25,'target_relocations':25,'normalization':'No byte masks or placed output. Each source R_X86_64_64 destination is compared by content to the corresponding target RELATIVE addend.'},
        'rejected_default_pic':{'source_sha256':digest((OUT/'pic.o').read_bytes()),'pointer_table_hex':picps.data().hex(),'pointer_section':picps.name,'relocations':pic_relocations,'reason':'100-byte relative-offset table differs in extent and relocation representation from the target 200-byte absolute-pointer table; no aligned-byte credit.'},
        'names':rows,'totals':{'length_bytes':200,'pointer_storage_bytes':200,'unique_string_bytes':len(coverage),'data_extent':400+len(coverage),'raw_equal_length_and_string_bytes':200+len(raw),'relocation_qualified_pointer_bytes':200,'unexplained_mismatches':0},
        'controls':{'string_single_bit_rejections':controls,'length_single_bit_rejections':len(lens),'shifted_destination_rejections':25,'extent_rejections':4,'equal_length_row_swap_rejected':True,'default_pic_pointer_extent':picps['sh_size'],'default_pic_target_extent':200,'default_pic_matches':False},
        'limits':['No text identity claimed; compiler function differs.','Static relocation-model probe is sufficient for these data objects, not proof of production flags.','No whole-crate, final-link, vtable, runtime or gate completion claim.','Names may be shared with public dependency copies; ownership is established by the fork consumer, not exclusive allocation.']}
    text=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if args.write: (P/'measurements.json').write_text(text, encoding="utf-8")
    else: assert (P/'measurements.json').read_text(encoding="utf-8")==text,'measurements drift'
    print(json.dumps({'target_sha256':SHA,'result':'PASS','totals':result['totals'],'controls':result['controls'],'fork_witnesses':len(locations)},sort_keys=True))

if __name__=='__main__': main()
