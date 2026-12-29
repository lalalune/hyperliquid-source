#!/usr/bin/env python3
"""Offline no-argument compiler/CFG comparison. Never execute the artifact."""
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
import machine as m
H=Path(__file__).resolve().parent
W=Path('work/re012-send-native'); W.mkdir(parents=True,exist_ok=True)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(*a): return subprocess.check_output(list(map(str,a)),text=True)
def lsda(data):
    def uleb(pos):
        n=shift=0
        while True:
            b=data[pos];pos+=1;n|=(b&127)<<shift
            if b<128:return n,pos
            shift+=7
    assert data[0]==255
    p=2
    if data[1]!=255: _,p=uleb(p)
    assert data[p]==1
    size,p=uleb(p+1);end=p+size; rows=[]
    while p<end:
        a,p=uleb(p);b,p=uleb(p);c,p=uleb(p);d,p=uleb(p)
        rows.append((m.START+a,m.START+a+b,m.START+c if c else 0,d))
    assert p==end
    return rows

def compile_once(name, source=H/'native.rs'):
    obj=W/(name+'.o')
    run('rustc','--edition=2021','--crate-type','lib','--crate-name','send_recovery','-O','--emit=obj',source,'-o',obj)
    ef=ELFFile(io.BytesIO(obj.read_bytes()))
    sec=ef.get_section_by_name('.text.send_native'); raw=sec.data();placed=bytearray(raw)
    syms=ef.get_section_by_name('.symtab'); reloc=ef.get_section_by_name('.rela.text.send_native')
    bindings={'other':(9,0x64dfdc8),'zero':(9,0x64dfdb8),'release_timer':(4,0x2ca0790),
              '_rjem_sdallocx':(9,0x64df4a0),'panic_in_cleanup':(9,0x64df4c0),'_Unwind_Resume':(4,0x63f0a50)}
    records=[]
    for r in reloc.iter_relocations():
        sym=syms.get_symbol(r['r_info_sym'])
        symbol=sym.name or ef.get_section(sym['st_shndx']).name
        key,=[k for k in bindings if k in symbol]
        kind,dest=bindings[key];p=r['r_offset'];add=r['r_addend']
        assert r['r_info_type']==kind and add==-4 and raw[p:p+4]==bytes(4)
        struct.pack_into('<i',placed,p,dest+add-(m.START+p))
        records.append(dict(offset=p,type=kind,role=key,destination=hex(dest),addend=add))
    assert len(records)==11
    exception=ef.get_section_by_name('.gcc_except_table.send_native').data()
    return raw,bytes(placed),records,exception

raw,placed,relocations,exception=compile_once('a')
assert (raw,placed,relocations,exception)==compile_once('b')
ops={x.address:x for x in m.cs.disasm(placed,m.START)}
assert sum(x.size for x in ops.values())==len(raw)
sites=lsda(exception)
cs=list(m.cases())
expected=[m.interpret(c) for c in cs]
target_covered=len(m.coverage);target_edges=len(m.edges)
m.coverage.clear();m.edges.clear()
actual=[m.interpret(c,ops,sites) for c in cs]
assert actual==expected,next(((c,a,b) for c,a,b in zip(cs,actual,expected) if a!=b),None)
assert set(ops)==m.coverage
covered=len(m.coverage);edges=len(m.edges)
mutations=[]
for address,ins in ops.items():
    # Four gates, driver choice and both ownership writes.
    if (ins.mnemonic=='cmp' and 'byte ptr' in ins.op_str) or (ins.mnemonic=='mov' and 'byte ptr' in ins.op_str):
        bad=bytearray(ins.bytes);bad[-1]^=1
        mutated={**ops,address:next(m.cs.disasm(bad,address))}
        witness=next((c for c,e in zip(cs,expected) if m.interpret(c,mutated,sites)!=e),None)
        assert witness is not None
        mutations.append({'offset':address-m.START,'original':ins.bytes.hex(),'mutant':bad.hex(),'case':witness})
for address in [m.START+0xa0,m.START+0xf1]:
    ins=ops[address];bad=bytearray(ins.bytes);bad[0]^=1
    mutated={**ops,address:next(m.cs.disasm(bad,address))}
    witness=next((c for c,e in zip(cs,expected) if m.interpret(c,mutated,sites)!=e),None)
    assert witness is not None
    mutations.append({'offset':address-m.START,'original':ins.bytes.hex(),'mutant':bad.hex(),'case':witness})
lsda_controls=[]
for landing in sorted({r[2] for r in sites if r[2]}):
    bad=[(a,b,0 if c==landing else c,d) for a,b,c,d in sites]
    witness=next((c for c,e in zip(cs,expected) if m.interpret(c,ops,bad)!=e),None)
    assert witness is not None
    lsda_controls.append({'landing_offset':landing-m.START,'case':witness})
# Binding is semantic: deliberately selecting the other driver must disagree.
bad=bytearray(placed)
r=next(r for r in relocations if r['role']=='zero')
struct.pack_into('<i',bad,r['offset'],0x64dfdc8-4-(m.START+r['offset']))
badops={x.address:x for x in m.cs.disasm(bad,m.START)}
witness=next((c for c,e in zip(cs,expected) if m.interpret(c,badops,sites)!=e),None)
assert witness is not None
# Retain the ordinary Option<Vec> alternative as a reproducible negative result:
# valid allocations agree, but its signed-positive hot-path predicate differs
# from the target on non-sentinel high-bit raw capacities.
source=(H/'native.rs').read_text(encoding="utf-8")
a=source.index('        let second = std::ptr::addr_of_mut!((*p).second);')
b=source.index('\n    }\n}',a)
negative=W/'option_negative.rs'
negative.write_text(source[:a]+'        ManuallyDrop::drop(&mut (*p).second);'+source[b:], encoding="utf-8")
nraw,nplaced,nrel,nexception=compile_once('negative',negative)
nops={x.address:x for x in m.cs.disasm(nplaced,m.START)}
nsites=lsda(nexception)
negative_case=next((c for c,e in zip(cs,expected) if m.interpret(c,nops,nsites)!=e),None)
assert negative_case is not None
negative_result={'extent':len(nraw),'raw_sha256':sha(nraw),'source_sha256':sha(negative.read_bytes()),'case':negative_case,
                 'target_trace':m.interpret(negative_case),'candidate_trace':m.interpret(negative_case,nops,nsites)}
native=[]
for opt in ['0','3']:
    exe=W/('test'+opt)
    run('rustc','--edition=2021','--test','-C','opt-level='+opt,H/'native.rs','-o',exe)
    out=run(exe,'--nocapture','--test-threads=1')
    assert '3456 normal/single-unwind cases passed' in out
    native.append({'opt_level':opt,'cases':3456})
record={'target_sha256':m.DIGEST,'fde':m.fde,'target_body_sha256':sha(m.raw),
        'source_sha256':sha((H/'native.rs').read_bytes()),'raw_hex':raw.hex(),'raw_sha256':sha(raw),
        'candidate_extent':len(raw),'target_extent':len(m.raw),'comparison_mode':'extent-mismatch',
        'aligned_byte_credit':0,'relocations':relocations,'candidate_lsda_hex':exception.hex(),
        'candidate_sites':sites,'target_sites':m.sites,'target_got':{hex(k):hex(m.image.relative[k]) for k in [0x64dfdc8,0x64dfdb8,0x64df4a0,0x64df4c0]},
        'caller':{'site':'0x2ca415d','bytes':m.image.read(0x2ca415d,5).hex()},
        'helper_fdes':[{**f,'sha256':sha(m.image.read(f['start'],f['end']-f['start']))} for f in [m.fde_of(m.image.data,a) for a in m.ROLES if a!=0x63f0a50]],
        'trace_cases':len(cs),'trace_sha256':sha(('\n'.join(actual)+'\n').encode()),
        'target_instructions':target_covered,'target_conditional_edges':target_edges,'ordinary_option_negative':negative_result,
        'candidate_instructions':covered,'conditional_edges':edges,'native_tests':native,
        'instruction_controls':mutations,'lsda_controls':lsda_controls,'wrong_driver_binding_case':witness,
        'tools':{'rustc':run('rustc','-Vv').strip(),'capstone':m.capstone.__version__,'objdump':run('objdump','--version').splitlines()[0]}}
outputs={'results.json':json.dumps(record,indent=2)+'\n',
         'candidate.txt':'\n'.join(f'{x.address-m.START:03x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in ops.values())+'\n'}
for name,text in outputs.items():
    (W/name).write_text(text, encoding="utf-8")
    if '--record' in sys.argv:(H/name).write_text(text, encoding="utf-8")
    else: assert (H/name).read_text(encoding="utf-8")==text,name
print(f'PASS: {len(cs)} compiled/target traces; {covered} instructions, {edges} conditional edges; 2 x 3456 native cases')
print(f'EXTENT MISMATCH retained: {len(raw)} candidate vs {len(m.raw)} target; zero byte credit')
print(f'PASS: {len(mutations)} instruction, {len(lsda_controls)} LSDA and one binding corruption controls; two reproducible builds')
