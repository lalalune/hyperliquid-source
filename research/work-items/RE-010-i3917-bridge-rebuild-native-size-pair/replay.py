#!/usr/bin/env python3
"""Static #115 comparison and execution of independently authored fixtures. MIT."""
import hashlib, io, json, random, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
WORK=ROOT/'work/worker32-native-size-pair'
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.run(args,cwd=ROOT,check=True,capture_output=True,text=True,**kw).stdout
def va(e,a,n):
    for s in e.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
            return s.data()[a-s['p_vaddr']:a-s['p_vaddr']+n]
    raise AssertionError(('unmapped',hex(a),n))
def main():
    record='--record' in sys.argv
    if not record:
        for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1); assert sha((HERE/name).read_bytes())==digest,name
    WORK.mkdir(parents=True,exist_ok=True)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==PIN
    target=ELFFile(io.BytesIO(raw))
    fdes={f['initial_location']:(f['address_range'],f.offset) for f in target.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    flags=['rustc','--edition=2021','--crate-name','native_sizes','-C','opt-level=3','-C','overflow-checks=yes','--remap-path-prefix',str(ROOT)+'=.']
    for i in (1,2):run(flags+['--crate-type=lib','--emit=obj',str(HERE/'sizes.rs'),'-o',str(WORK/f'{i}.o')])
    obj=(WORK/'1.o').read_bytes();assert obj==(WORK/'2.o').read_bytes()
    elf=ELFFile(io.BytesIO(obj));ss=list(elf.iter_sections())
    texts={k:next(s for s in ss if s.name.startswith('.text.') and '4'+k+'17h' in s.name) for k in ('head','tail')}
    table=elf.get_section_by_name(texts['tail'].name.replace('.text.','.rodata.'))
    placements={texts['head'].name:0x169e650,texts['tail'].name:0x169e6d0,table.name:0x47b784}
    # Named panic slots come from target ELF dynamic relocations, checked below.
    slots={'panic_const_add_overflow':0x64df520,'panic_const_mul_overflow':0x64df870}
    dyn={r['r_offset']:dict(r.entry) for s in target.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations()}
    helpers=[]
    for name,slot in slots.items():
        r=dyn[slot];assert r['r_info_type']==8
        dest=r['r_addend'];assert dest==({'panic_const_add_overflow':0x1681da0,'panic_const_mul_overflow':0x1681dc0}[name])
        assert fdes[dest][0]==25
        helpers.append(dict(name=name,slot=hex(slot),relocation=r,callee=hex(dest),fde=fdes[dest],sha256=sha(va(target,dest,25))))
    def rels(sec):
        out=[]
        for rs in ss:
            if not isinstance(rs,RelocationSection) or ss[rs['sh_info']].name!=sec.name:continue
            syms=ss[rs['sh_link']]
            for r in rs.iter_relocations():
                sym=syms.get_symbol(r['r_info_sym']);idx=sym['st_shndx']
                out.append(dict(offset=r['r_offset'],type=r['r_info_type'],symbol=sym.name,section=ss[idx].name if isinstance(idx,int) else None,value=sym['st_value'],addend=r['r_addend']))
        return out
    def place(body,base,rr):
        out=bytearray(body);used=set()
        for r in rr:
            off=r['offset'];assert r['type'] in (2,4,9)
            assert 0<=off<=len(body)-4 and not used.intersection(range(off,off+4))
            used.update(range(off,off+4))
            out[off:off+4]=struct.pack('<i',r['destination']+r['value']+r['addend']-(base+off))
        return bytes(out)
    records=[];asm=[];controls=0
    for key,sec in [('head',texts['head']),('tail',texts['tail']),('table',table)]:
        base=placements[sec.name];body=sec.data();n={'head':122,'tail':240,'table':20}[key]
        assert len(body)==n;original=va(target,base,n);rr=rels(sec)
        for r in rr:
            if r['section'] in placements:
                r['destination']=placements[r['section']];r['binding']='fixed function/table placement'
            elif r['type']==9:
                name=next(k for k in slots if k in r['symbol']);r['destination']=slots[name];r['binding']='ELF checked panic GOT slot'
            else:
                assert r['type']==2 and r['section'].startswith('.data.rel.ro.')
                off=r['offset'];dest=base+off+4+struct.unpack('<i',original[off:off+4])[0]
                r['destination']=dest-r['value'];r['binding']='target-selected Location; data unequal, conditional'
                r['source_data_hex']=elf.get_section_by_name(r['section']).data().hex()
                r['target_data_hex']=va(target,dest,24).hex()
                r['source_data_relocations']=rels(elf.get_section_by_name(r['section']))
                assert r['source_data_hex']!=r['target_data_hex']
        placed=place(body,base,rr);assert placed==original,key
        for j in range(n):
            if any(r['offset']<=j<r['offset']+4 for r in rr):continue
            bad=bytearray(body);bad[j]^=1;assert place(bad,base,rr)!=original;controls+=1
        for i in range(len(rr)):
            for delta in (-1,1):
                bad=[dict(r) for r in rr];bad[i]['destination']+=delta
                assert place(body,base,bad)!=original;controls+=1
        assert placed[:-1]!=original;controls+=1
        row=dict(name=key,start=hex(base),length=n,sha256=sha(original),source_hex=body.hex(),placed_hex=placed.hex(),unplaced_equal=sum(a==b for a,b in zip(body,original)),relocations=rr)
        if key!='table':
            assert fdes[base][0]==n;row['fde']=fdes[base]
            ins=list(md.disasm(original,base));assert sum(i.size for i in ins)==n
            row['cfg']=[[hex(i.address),i.mnemonic,i.op_str] for i in ins if i.mnemonic.startswith('j') or i.mnemonic=='call']
            asm += [f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
        records.append(row)
    # Disjoint serializer call sites authenticate allocation to ABI word encoding.
    callers=[]
    for start,n,sites in [(0x169e1d0,0x172,[(0x169e205,0x169e650),(0x169e232,0x169e6d0)]),(0x169e350,0x24b,[(0x169e3b3,0x169e650),(0x169e3c4,0x169e6d0)])]:
        assert fdes[start][0]==n
        for at,dest in sites:
            b=va(target,at,5);assert b[0]==0xe8 and at+5+struct.unpack('<i',b[1:])[0]==dest
        callers.append(dict(start=hex(start),length=n,sha256=sha(va(target,start,n)),fde=fdes[start],sites=sites))
    # Integer oracle uses observed tag dispatch, checked u32 shifts/additions.
    def calc(t,tail=False):
        tag,p=t
        if not tail:
            v=p*32 if tag==0 else sum(calc(c) for c in p) if tag==1 else 32
        else:
            v=0 if tag in (0,1) else p*32 if tag==2 else (32 if tag==4 else 0)+sum(calc(c)+calc(c,True) for c in p)
        if v>0xffffffff:raise OverflowError
        return v
    def expect(t):
        out=[]
        for which in (False,True):
            try:out.append(str(calc(t,which)))
            except OverflowError:out.append('overflow')
        return ' '.join(out)
    def wire(t):
        k,p=t
        return f'{k} {p}' if k in (0,2) else f'{k} {len(p)} '+ ' '.join(wire(c) for c in p)
    counts=[0,1,2,31,32,33,0x7fffffe,0x7ffffff,0x8000000,0xffffffff]
    leaves=[(tag,n) for tag in (0,2) for n in counts]
    cases=leaves[:]
    for tag in (1,3,4):
        for n in (0,1,2,3,7,16,33):
            cases.append((tag,[(0,0)]*n))
            for pos in range(n):
                for leaf in leaves:
                    v=[(0,1)]*n;v[pos]=leaf;cases.append((tag,v))
        for a in leaves:
            for b in leaves:cases.append((tag,[a,b]))
    for depth in (1,2,8,32,128):
        for leaf in leaves:
            t=leaf
            for d in range(depth):t=((1,3,4)[d%3],[t])
            cases.append(t)
    rng=random.Random(115391732)
    def tree(d):return rng.choice(leaves) if not d or rng.randrange(3)==0 else (rng.choice((1,3,4)),[tree(d-1) for _ in range(rng.randrange(5))])
    cases += [tree(5) for _ in range(1000)]
    inputs='\n'.join(map(wire,cases))+'\n';expected=list(map(expect,cases))
    def execute(d,name):
        exe=WORK/name;run(flags+[str(d/'driver.rs'),'-o',str(exe)])
        got=run([str(exe)],input=inputs).splitlines();assert len(got)==len(expected)
        return got
    assert execute(HERE,'driver')==expected
    source=(HERE/'sizes.rs').read_text(encoding="utf-8");mutants=[]
    for i,(old,new) in enumerate([('n * 32','n * 31'),('fold(32,','fold(0,'),('sum + head(c) + tail(c)','sum + tail(c)'),('v.iter().fold(0','v.iter().skip(1).fold(0')]):
        assert old in source;d=WORK/f'mutant{i}';d.mkdir(exist_ok=True)
        (d/'sizes.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'driver.rs').write_bytes((HERE/'driver.rs').read_bytes())
        bad=execute(d,f'mutant{i}-exe');k=sum(a!=b for a,b in zip(bad,expected));assert k;mutants.append(k)
    # Preserve the initial semantically equivalent, codegen-negative candidate.
    negative=source.replace('Layout::Dynamic(..) | Layout::DynamicGroup(..) | Layout::Array(..) => 32,','_ => 32,')
    assert negative!=source
    (WORK/'wildcard.rs').write_text(negative, encoding="utf-8")
    run(flags+['--crate-type=lib','--emit=obj',str(WORK/'wildcard.rs'),'-o',str(WORK/'wildcard.o')])
    ne=ELFFile(io.BytesIO((WORK/'wildcard.o').read_bytes()))
    nb=next(s.data() for s in ne.iter_sections() if s.name.startswith('.text.') and '4head17h' in s.name)
    nr=records[0];mask={j for r in nr['relocations'] for j in range(r['offset'],r['offset']+4)}
    negative_differences=[i for i,(a,b) in enumerate(zip(nb,bytes.fromhex(nr['source_hex']))) if a!=b and i not in mask]
    assert negative_differences
    result=dict(negative_wildcard=dict(length=len(nb),hex=nb.hex(),nonrelocation_differences=negative_differences),target_sha256=PIN,compiler=run(['rustc','--version','--verbose']),object_sha256=sha(obj),records=records,helpers=helpers,callers=callers,cases=len(cases),overflow_cases=sum('overflow' in x for x in expected),fixture_sha256=sha(inputs.encode()),expected_sha256=sha(('\n'.join(expected)+'\n').encode()),mutant_failures=mutants,comparison_controls=controls)
    text=json.dumps(result,indent=2)+'\n';listing='\n'.join(asm)+'\n'
    if record:(HERE/'results.json').write_text(text, encoding="utf-8");(HERE/'observations.asm').write_text(listing, encoding="utf-8")
    else:assert text==(HERE/'results.json').read_text(encoding="utf-8");assert listing==(HERE/'observations.asm').read_text(encoding="utf-8")
    print(f'PASS: functions 362/362 conditionally placed bytes; table 20/20; identical builds; {len(cases)} fixtures; mutants {mutants}; {controls} comparison controls')
if __name__=='__main__':main()
