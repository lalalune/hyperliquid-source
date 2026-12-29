#!/usr/bin/env python3
"""No-argument offline replay. Executes only independently authored Rust fixtures."""
import hashlib, io, json, random, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
W=ROOT/'work/w32-native-raw-writer'; RECORD='--record' in sys.argv
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DEP='research/work-items/RE-010-i3917-bridge-rebuild-dynamic-word-tail/implementation.rs'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,**kw):
    p=subprocess.run([str(x) for x in args],cwd=ROOT,text=True,capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout

def static():
    sys.path.insert(0,str(ROOT/'tools'))
    from elf_index import sections
    from fde_extents import eh_frame_records
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    secs=sections(data)
    def get(va,n):
        s,=[s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
        o=s['offset']+va-s['address'];return data[o:o+n]
    _,fs=eh_frame_records(data,secs)
    starts=[0x169df80,0x169de60,0x169e1d0,0x169e5a0,0x169c890,0x169d4d0]
    fdes=[f for f in fs if f['start'] in starts];assert len(fdes)==len(starts)
    assert next(f['end'] for f in fdes if f['start']==0x169df80)==0x169e1c4
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    body=get(0x169df80,580);ins=list(md.disasm(body,0x169df80))
    assert sum(i.size for i in ins)==580
    table=get(0x47b754,28);dest=[0x47b754+x for x in struct.unpack('<7i',table)]
    assert dest==[0x169e02c,0x169e082,0x169dfb3,0x169dfd4,0x169dfd4,0x169e139,0x169dfb3]
    elf=ELFFile(io.BytesIO(data));rel=elf.get_section_by_name('.rela.dyn');syms=elf.get_section(rel['sh_link'])
    rels={r['r_offset']:r for r in rel.iter_relocations()};refs=[]
    for i in ins:
        for op in i.operands:
            if op.type==3 and i.reg_name(op.mem.base)=='rip':
                va=i.address+i.size+op.mem.disp;r=rels.get(va)
                refs.append(dict(site=hex(i.address),va=hex(va),relocation=None if r is None else dict(type=r['r_info_type'],addend=r['r_addend'],symbol=syms.get_symbol(r['r_info_sym']).name)))
    # Independently check both callers' argument forwarding and actual direct edges.
    calls=[]
    for at in [0x169e2b3,0x169e60e]:
        b=get(at,5);assert b[0] in (0xe8,0xe9) and at+5+struct.unpack('<i',b[1:])[0]==0x169df80
        calls.append(dict(at=hex(at),hex=b.hex()))
    assert get(0x169dfb3,8).hex()=='488b4610488b5618'
    assert get(0x169dfcf,5).hex()=='e98cfeffff'
    assert get(0x169e139,4).hex()=='0fb66e01'
    branches=[dict(at=hex(i.address),hex=i.bytes.hex(),op=i.mnemonic,args=i.op_str) for i in ins if i.mnemonic.startswith('j') or i.mnemonic=='call']
    result=dict(target_sha256=PIN,start=hex(0x169df80),end=hex(0x169e1c4),file_offset=hex(0x169cf80),body_sha256=sha(body),fdes=fdes,dependency_bodies={hex(f['start']):sha(get(f['start'],f['end']-f['start'])) for f in fdes},table_hex=table.hex(),dispatch=list(map(hex,dest)),edges=branches,references=refs,callers=calls)
    asm='\n'.join(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    return result,asm,body,dest

def fixtures(dest):
    cases=[]
    for n in list(range(98))+[127,128,129,255,256,257,511,512,513,1023,1024,1025]:
        payload=bytes((i*73+n*11)%256 for i in range(n))
        for tag in (1,2,6):
            for prefix,spare,poison in [(0,0,0),(1,0,0xa5),(3,1,0xff),(2,40,0x37)]:cases.append((tag,prefix,spare,poison,payload))
    for tag,n in [(0,20),(3,32),(4,32)]:
        for bit in range(n*8):
            payload=(1<<bit).to_bytes(n,'little')
            for poison in [0,255]:cases.append((tag,2,0,poison,payload))
        cases.append((tag,0,1,0xa5,bytes([255])*n))
    for b in range(256):cases.append((5,1,b%3,255,bytes([b])))
    for tag in (7,8,9):
        for prefix in range(4):
            for poison in [0,0x55,255]:cases.append((tag,prefix,0,poison,b''))
    def expected(c):
        tag,prefix,_,_,payload=c
        out=b''.join(bytes([0xc0+i])*32 for i in range(prefix));status='ok'
        target=dest[tag] if tag<7 else 0x169e195
        if target==0x169e02c:out+=bytes(12)+payload
        elif target in (0x169e082,0x169dfb3):
            if target==0x169dfb3:out+=bytes(28)+(len(payload)&0xffffffff).to_bytes(4,'big')
            out+=payload+bytes((-len(payload))%32)
        elif target==0x169dfd4:out+=int.from_bytes(payload,'little').to_bytes(32,'big')
        elif target==0x169e139:out+=bytes(31)+payload
        else:status='panic'
        return status+' '+out.hex()
    wire=''.join(f'{a} {b} {c} {d} {e.hex() or "-"}\n' for a,b,c,d,e in cases)
    return cases,wire,[expected(c) for c in cases]

def object_record(path,section):
    obj=path.read_bytes();elf=ELFFile(io.BytesIO(obj));secs=list(elf.iter_sections())
    sec=elf.get_section_by_name(section);assert sec is not None
    rels=[]
    for rsec in secs:
        if not isinstance(rsec,RelocationSection) or secs[rsec['sh_info']].name!=section:continue
        symtab=secs[rsec['sh_link']]
        for r in rsec.iter_relocations():
            s=symtab.get_symbol(r['r_info_sym']);idx=s['st_shndx'];target=secs[idx] if isinstance(idx,int) else None
            rels.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=s.name,section=None if target is None else target.name,referent_sha256=None if target is None else sha(target.data())))
    return dict(object_sha256=sha(obj),length=sec['sh_size'],body_sha256=sha(sec.data()),relocations=rels),sec.data()

def main():
    if not RECORD:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
    inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for path,digest in inputs['files'].items():assert sha((ROOT/path).read_bytes())==digest,path
    W.mkdir(parents=True,exist_ok=True)
    original,asm,target,dest=static()
    flags=['rustc','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','--remap-path-prefix',str(ROOT)+'=.']
    assert run(['rustc','--version']).strip()=='rustc 1.95.0 (59807616e 2026-04-14)'
    for n in (1,2):
        (W/f'build{n}').mkdir(exist_ok=True)
        run(flags+['--crate-name','dynamic_tail','--crate-type=rlib',ROOT/DEP,'-o',W/f'build{n}/libdynamic.rlib'])
        run(flags+['--crate-name','native_raw_writer','--crate-type=lib','--emit=obj','--extern',f'dynamic_tail={W}/build{n}/libdynamic.rlib',P/'implementation.rs','-o',W/f'writer{n}.o'])
    assert (W/'writer1.o').read_bytes()==(W/'writer2.o').read_bytes()
    assert (W/'build1/libdynamic.rlib').read_bytes()==(W/'build2/libdynamic.rlib').read_bytes()
    comparison,body=object_record(W/'writer1.o','.text.raw_words')
    comparison.update(target_length=len(target),target_sha256=sha(target),mode='extent-mismatch' if len(body)!=len(target) else 'equal-extent',masks=[],placement_applied=False)
    # Preserve every object edge, including the genuinely linked dynamic helper.
    assert any('append_dynamic_bytes' in r['symbol'] for r in comparison['relocations'])
    archive=W/'build1/libdynamic.rlib'; matches=[]
    for member in run(['ar','t',archive]).splitlines():
        if not member.endswith('.o'):continue
        raw=subprocess.run(['ar','p',str(archive),member],check=True,capture_output=True).stdout
        elf=ELFFile(io.BytesIO(raw))
        for sec in elf.iter_sections():
            if sec.name.startswith('.text.') and 'append_dynamic_bytes' in sec.name:
                matches.append((raw,sec.name))
    assert len(matches)==1
    dep_obj,dep_section=matches[0];(W/'linked-dynamic.o').write_bytes(dep_obj)
    linked,dep_body=object_record(W/'linked-dynamic.o',dep_section)
    linked.update(archive_sha256=sha(archive.read_bytes()),target_length=279,target_sha256=original['dependency_bodies']['0x169de60'],mode='extent-mismatch')
    comparison['linked_dynamic']=linked
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    decoded=list(md.disasm(body,0));assert sum(i.size for i in decoded)==len(body)
    comparison['source_edges']=[dict(offset=i.address,hex=i.bytes.hex(),op=i.mnemonic,args=i.op_str) for i in decoded if i.mnemonic.startswith('j') or i.mnemonic=='call']
    external=['--extern',f'dynamic_tail={W}/build1/libdynamic.rlib']
    run(flags+external+[P/'driver.rs','-o',W/'driver'])
    cases,wire,expected=fixtures(dest)
    output=run([W/'driver'],input=wire).splitlines()
    assert output==expected, next(((i,a,b) for i,(a,b) in enumerate(zip(output,expected)) if a!=b),'length')
    # Deliberately change native offsets, byte projection, limb order, padding,
    # dynamic framing, and the compound no-write contract. Compile each mutant.
    source=(P/'implementation.rs').read_text(encoding="utf-8");driver=(P/'driver.rs').read_text(encoding="utf-8")
    mutations={
        'address_shift':('token.0[1..21]','token.0[2..22]'),
        'integer_limb_order':('token.word(32-i*8)','token.word(8+i*8)'),
        'bool_coercion':('word[31] = token.0[1];','word[31] = u8::from(token.0[1] != 0);'),
        'fixed_padding':('let mut word = [0;32];\n                word[..take]','let mut word = [0xff;32];\n                word[..take]'),
        'dynamic_missing_length':('2 | 6 => dynamic::append_dynamic_bytes(out, token.bytes()),','2 | 6 => { let b=token.bytes(); for c in b.chunks(32) { let mut w=[0;32]; w[..c.len()].copy_from_slice(c); out.push(w); } },'),
        'compound_write':('_ => panic!("compound token at raw word boundary"),','_ => { out.push([0;32]); panic!("compound token at raw word boundary"); },'),
    }
    rejected={}
    for name,(old,new) in mutations.items():
        assert source.count(old)==1,name
        folder=W/name;folder.mkdir(exist_ok=True)
        (folder/'implementation.rs').write_text(source.replace(old,new), encoding="utf-8");(folder/'driver.rs').write_text(driver, encoding="utf-8")
        run(flags+external+[folder/'driver.rs','-o',folder/'driver'])
        bad=run([folder/'driver'],input=wire).splitlines()
        count=sum(a!=b for a,b in zip(bad,expected));assert count>0,name;rejected[name]=count
    # Integrity controls cover the entire body and every dispatch byte, plus
    # extent truncation. They test authentication, not machine-code semantics.
    controls=0
    for data in (target,bytes.fromhex(original['table_hex'])):
        for i in range(len(data)):
            changed=bytearray(data);changed[i]^=1;assert sha(changed)!=sha(data);controls+=1
        assert sha(data[:-1])!=sha(data);controls+=1
    result=dict(fixtures=len(cases),output_sha256=sha(('\n'.join(output)+'\n').encode()),mutants_rejected=rejected,integrity_controls=controls,identical_builds=True,rustc=run(['rustc','-vV']).strip(),comparison=comparison)
    products={'records.json':json.dumps(original,indent=2)+'\n','observations.asm':asm,'results.json':json.dumps(result,indent=2)+'\n','fresh.hex':body.hex()+'\n','linked-dynamic.hex':dep_body.hex()+'\n'}
    for name,value in products.items():
        if RECORD:(P/name).write_text(value, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==value,name
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
