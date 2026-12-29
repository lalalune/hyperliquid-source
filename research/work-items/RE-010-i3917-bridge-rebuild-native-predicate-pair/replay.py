#!/usr/bin/env python3
"""Fresh compiler comparison, ELF relocation application and authored-only tests."""
import hashlib, importlib.util, io, json, random, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
WORK=ROOT/'work/worker32-native-predicate-pair'
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(x): return hashlib.sha256(x).hexdigest()
def run(args,**kw):return subprocess.run(args,cwd=ROOT,check=True,text=True,capture_output=True,**kw).stdout
def main():
    if '--record' not in __import__('sys').argv:
        for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1)
            assert sha((HERE/name).read_bytes())==digest, name
    WORK.mkdir(parents=True,exist_ok=True)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes(); assert sha(raw)==PIN
    sp=importlib.util.spec_from_file_location('support',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    h=importlib.util.module_from_spec(sp);sp.loader.exec_module(h)
    image=h.Image(raw);_,fdes=h.eh_frame_records(raw,image.sections)
    previous=json.loads((HERE.parent/'RE-010-i3917-bridge-rebuild-token-normalization/records.json').read_text(encoding="utf-8"))
    for f in previous['functions'][:2]:
        assert f['fde'] in fdes
        assert sha(image.get(f['start'],f['end']-f['start']))==f['sha256']
    normalizer=previous['functions'][2]
    assert normalizer['fde'] in fdes
    assert sha(image.get(normalizer['start'],normalizer['end']-normalizer['start']))==normalizer['sha256']
    callers=[]
    for at,dest in [(0x169dd54,0x169db30),(0x169de00,0x169da90)]:
        code=image.get(at,5); assert code[0]==0xe8
        assert at+5+struct.unpack('<i',code[1:])[0]==dest
        callers.append(dict(at=hex(at),target=hex(dest),hex=code.hex()))
    flags=['rustc','--edition=2021','--crate-name','native_predicate','--crate-type=lib','--emit=obj','-C','opt-level=3','--remap-path-prefix',str(ROOT)+'=.']
    for i in (1,2):run(flags+[str(HERE/'predicate.rs'),'-o',str(WORK/f'build{i}.o')])
    obj=(WORK/'build1.o').read_bytes();assert obj==(WORK/'build2.o').read_bytes()
    elf=ELFFile(io.BytesIO(obj));sections=list(elf.iter_sections())
    texts={k:next(s for s in sections if s.name.startswith('.text.') and '1'+k+'17h' in s.name) for k in ('a','b')}
    tables={k:next(s for s in sections if s.name==texts[k].name.replace('.text.','.rodata.')) for k in texts}
    placements={texts['a'].name:0x169da90,texts['b'].name:0x169db30,tables['a'].name:0x47b6b8,tables['b'].name:0x47b6d8}
    def relocations(sec):
        result=[]
        for rsec in sections:
            if not isinstance(rsec,RelocationSection) or sections[rsec['sh_info']].name!=sec.name:continue
            symtab=sections[rsec['sh_link']]
            for r in rsec.iter_relocations():
                sym=symtab.get_symbol(r['r_info_sym']); target=sections[sym['st_shndx']].name
                result.append(dict(offset=r['r_offset'],type=r['r_info_type'],target=target,symbol_value=sym['st_value'],addend=r['r_addend']))
        return result
    def place(body,base,rels,locs):
        out=bytearray(body);used=set()
        for r in rels:
            assert r['type'] in (2,4)
            off=r['offset'];assert 0<=off<=len(out)-4 and not used.intersection(range(off,off+4))
            used.update(range(off,off+4))
            out[off:off+4]=struct.pack('<i',locs[r['target']]+r['symbol_value']+r['addend']-(base+off))
        return bytes(out)
    records=[];asm=[];controls=0;md=Cs(CS_ARCH_X86,CS_MODE_64)
    for k in ('a','b'):
        for kind,sec in [('function',texts[k]),('table',tables[k])]:
            base=placements[sec.name];body=sec.data();rels=relocations(sec)
            target=image.get(base,len(body));placed=place(body,base,rels,placements)
            assert len(body)==(158 if kind=='function' else 32)
            assert placed==target,(k,kind)
            for j in range(len(body)):
                # Corrupt compiler bytes outside fields; fields are separately tested below.
                if any(r['offset']<=j<r['offset']+4 for r in rels):continue
                bad=bytearray(body);bad[j]^=1
                assert place(bad,base,rels,placements)!=target;controls+=1
            for r in rels:
                for delta in (-1,1):
                    bad=[dict(x) for x in rels];bad[rels.index(r)]['addend']+=delta
                    assert place(body,base,bad,placements)!=target;controls+=1
            assert placed[:-1]!=target;controls+=1
            record=dict(name=k,kind=kind,va=hex(base),length=len(body),source_sha256=sha(body),target_sha256=sha(target),unplaced_equal=sum(a==b for a,b in zip(body,target)),placed_equal=len(body),relocations=rels,source_hex=body.hex(),placed_hex=placed.hex())
            if kind=='function':
                ins=list(md.disasm(target,base));assert sum(i.size for i in ins)==len(target)
                record['fde']=next(f for f in fdes if f['start']==base and f['end']==base+len(body))
                record['edges']=[dict(at=hex(i.address),op=i.mnemonic,args=i.op_str) for i in ins if i.mnemonic.startswith('j') or i.mnemonic=='call']
                asm += [f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
            records.append(record)
    # Table destinations, not source match arms, select expected recursive behavior.
    tabs=[dict(enumerate([t['base']+x for x in struct.unpack('<8i',image.get(t['base'],32))],2)) for t in previous['tables'][:2]]
    def expected(t,which=0):
        tag,children=t;dest=tabs[which].get(tag,(0x169dab4,0x169db54)[which])
        if dest in (0x169dab2,0x169db52):return 1
        if dest in (0x169dab4,0x169db54):return 0
        nxt=1 if dest in (0x169dabc,0x169db5c) else 0
        return int(any(expected(c,nxt) for c in children))
    def wire(t):return str(t[0])+(' '+str(len(t[1]))+' '+ ' '.join(wire(x) for x in t[1]) if 7<=t[0]<=9 else '')
    leaves=[(i,[]) for i in range(10)];cases=leaves[:]
    for g in (7,8,9):
        for n in (0,1,2,3,7,16,33):
            cases.append((g,[(0,[])]*n))
            for pos in range(n):
                for leaf in leaves:
                    c=[(0,[])]*n;c[pos]=leaf;cases.append((g,c))
    for depth in (1,2,8,32,128):
        for leaf in leaves:
            t=leaf
            for d in range(depth):t=(7 if d%2 else 9,[(0,[]),t,(5,[])])
            cases.append(t)
    rng=random.Random(391732115)
    def tree(d):return rng.choice(leaves) if d==0 or rng.randrange(3)==0 else (rng.choice((7,8,9)),[tree(d-1) for _ in range(rng.randrange(5))])
    cases += [tree(5) for _ in range(1000)]
    inputs='\n'.join(map(wire,cases))+'\n';want=[f'{expected(t)} {expected(t,1)}' for t in cases]
    def execute(directory,name):
        exe=WORK/name
        run(['rustc','--edition=2021','-C','opt-level=3',str(directory/'driver.rs'),'-o',str(exe)])
        return run([str(exe)],input=inputs).splitlines()
    assert execute(HERE,'driver')==want
    source=(HERE/'predicate.rs').read_text(encoding="utf-8");killed=[]
    for i,(old,new) in enumerate([('2|6|8 => true','2|6 => true'),('.any(|c|','.all(|c|'),('t.children,t.len','t.children,t.len.saturating_sub(1)'),('9 => std::slice','10 => std::slice')]):
        assert old in source
        d=WORK/f'mutant{i}';d.mkdir(exist_ok=True)
        (d/'predicate.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'driver.rs').write_bytes((HERE/'driver.rs').read_bytes())
        actual=execute(d,f'mutant-exe{i}');n=sum(a!=b for a,b in zip(actual,want));assert n>0;killed.append(n)
    summary=dict(target_sha256=PIN,caller_fde=normalizer['fde'],caller_sha256=normalizer['sha256'],callers=callers,compiler=run(['rustc','--version','--verbose']),object_sha256=sha(obj),records=records,cases=len(cases),mutant_failures=killed,comparison_controls=controls)
    text=json.dumps(summary,indent=2)+'\n';listing='\n'.join(asm)+'\n'
    if '--record' in __import__('sys').argv:
        (HERE/'results.json').write_text(text, encoding="utf-8");(HERE/'observations.asm').write_text(listing, encoding="utf-8")
    else:
        assert text==(HERE/'results.json').read_text(encoding="utf-8");assert listing==(HERE/'observations.asm').read_text(encoding="utf-8")
    print(f'PASS: two identical builds; functions 316/316 placed bytes; tables 64/64 placed bytes; {len(cases)} cases; four mutants rejected {killed}; {controls} comparison controls')
if __name__=='__main__':main()
