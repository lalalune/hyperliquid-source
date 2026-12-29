#!/usr/bin/env python3
"""Static #115 writer evidence and offline checks. Never executes target code."""
import bisect, hashlib, io, json, os, re, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/envelope12-writer'
TARGET=ROOT/'artifacts/node/115/hl-node'
SOURCE=ROOT/'src/bincode-fork/src/forward.rs'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x542cc40,0x542cfc0
WRITE='--write' in sys.argv

def digest(b): return hashlib.sha256(b).hexdigest()
def run(args,ok=True,**kw):
    p=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,text=True,**kw)
    if ok and p.returncode: raise RuntimeError(f'{args}: exit {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p

def span(e,a,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise AssertionError(hex(a))

def save(name,obj):
    data=obj if isinstance(obj,str) else json.dumps(obj,indent=2)+'\n'
    if WRITE: (P/name).write_text(data, encoding="utf-8")
    else: assert (P/name).read_text(encoding="utf-8")==data, f'{name}: replay differs'

ANCHORS={0x542cc53:'4c8b3e',0x542cc60:'48630481',0x542cd56:'498b5728',
 0x542ce5e:'4d8b7d20',0x542ce82:'498b7518',0x542ce91:'4939c7',
 0x542cea6:'ff155c260b01',0x542ceb0:'4c01ff',0x542cce3:'4883c608',
 0x542cee7:'498b5708',0x542cef9:'498b7710',0x542cf38:'48c70308000000'}
ARMS=[0x542cc69,0x542ce3b,0x542cd36,0x542cdab,0x542ccf0,0x542ceb9,
      0x542cec2,0x542ce2f,0x542cf20,0x542cd2a,0x542cecb,0x542cca3]
CONSTANTS=[0x459e6c,0x45a05c,0x459fbc,0x459fc4,0x459e70,0x459e5c,
           0x45a008,0x459e74,0x45a0c8,0x459e44,0x45a120,0x45a0e4]

def validate(body,table,values):
    for a,h in ANCHORS.items(): assert body[a-START:a-START+len(bytes.fromhex(h))]==bytes.fromhex(h)
    assert [0x924120+x for x in struct.unpack('<12i',table)]==ARMS
    assert [int.from_bytes(x,'little') for x in values]==list(range(12))

def static():
    data=TARGET.read_bytes(); assert digest(data)==SHA
    e=ELFFile(io.BytesIO(data)); body=span(e,START,END-START)
    table=span(e,0x924120,48); values=[span(e,a,4) for a in CONSTANTS]
    validate(body,table,values)
    controls=[]
    for a in ANCHORS:
        b=bytearray(body); b[a-START]^=1; controls.append((b,table,values))
    for n in range(12):
        b=bytearray(table); b[4*n]^=1; controls.append((body,b,values))
        v=values[:]; v[n]=bytes([v[n][0]^1])+v[n][1:]; controls.append((body,table,v))
    for args in controls:
        try: validate(*args)
        except AssertionError: pass
        else: raise AssertionError('corruption accepted')
    frames=run(['readelf','-W','--debug-dump=frames-interp',TARGET]).stdout
    fdes={int(a,16):(int(b,16),line) for line in frames.splitlines()
          if (m:=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)) for a,b in [m.groups()]}
    assert fdes[START][0]==END
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(body,START)); assert sum(i.size for i in ins)==len(body)
    boundaries={i.address for i in ins}; assert set(ARMS)<=boundaries
    branches=[]; calls=[]; helpers={}
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==2:
            assert i.operands[0].imm in boundaries
            branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=='call':
            target=i.operands[0].imm if i.operands[0].type==2 else 0x64df508
            calls.append([hex(i.address),hex(target)])
            if target in fdes:
                end=fdes[target][0]
                helpers[hex(target)]={'end':hex(end),'sha256':digest(span(e,target,end-target)),'fde':fdes[target][1]}
    assert set(helpers)==set(map(hex,[0x5821f30,0x581f160,0x4e09fe0,0x5822910,0x5822260,0x4fb5fb0,0x5963a10]))
    # Actual dynamic relocation identity for the sole indirect call.
    memcpy=[]
    for rs in e.iter_sections():
        if isinstance(rs,RelocationSection):
            syms=e.get_section(rs['sh_link'])
            for r in rs.iter_relocations():
                if r['r_offset']==0x64df508:
                    memcpy.append([r['r_info_type'],syms.get_symbol(r['r_info_sym']).name,r['r_addend']])
    assert memcpy==[[6,'memcpy',0]]
    text=e.get_section_by_name('.text'); tb=text.data(); base=text['sh_addr']; starts=sorted(fdes); callers=[]
    for m in re.finditer(b'\xe8',tb):
        o=m.start()
        if o+5>len(tb) or base+o+5+int.from_bytes(tb[o+1:o+5],'little',signed=True)!=START:continue
        site=base+o; owner=starts[bisect.bisect_right(starts,site)-1]; end=fdes[owner][0]
        if not owner<=site<end:continue
        decoded=list(md.disasm(span(e,owner,end-owner),owner))
        if sum(i.size for i in decoded)!=end-owner:continue
        idx=next((n for n,i in enumerate(decoded) if i.address==site and i.mnemonic=='call'),None)
        if idx is None:continue
        callers.append({'site':hex(site),'owner':hex(owner),'end':hex(end),'fde':fdes[owner][1],
                        'direct_calls':[[hex(i.address),hex(i.operands[0].imm)] for i in decoded if i.mnemonic=='call' and i.operands[0].type==2],
                        'context':[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in decoded[max(0,idx-3):idx+3]]})
    assert len(callers)==1
    assert ['0x58230fb','0x542cfc0'] in callers[0]['direct_calls']
    fixed=span(e,0x5822260,120)
    assert fixed[0x32:0x36].hex()=='4883c620'
    save('fixed32.asm','\n'.join(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(fixed,0x5822260))+'\n')
    save('target.asm','\n'.join(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n')
    save('observations.json',{'target_sha256':SHA,'range':[hex(START),hex(END)],'length':len(body),
      'body_sha256':digest(body),'fde':fdes[START][1],'instructions':len(ins),'branches':branches,
      'jump_table':{'va':'0x924120','hex':table.hex(),'arms':list(map(hex,ARMS))},
      'tag_constants':{hex(a):v.hex() for a,v in zip(CONSTANTS,values)},'calls':calls,'helpers':helpers,
      'memcpy_relocation':memcpy,'callers':callers,'static_mutations_rejected':len(controls)})
    print(f'STATIC: full {len(body)}-byte FDE, 12 jump-table arms, {len(callers)} validated callers, {len(controls)} corruptions rejected')
    return body,calls

def compile_probe(target,calls):
    flags=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes']
    run(flags+['--crate-type=rlib','--crate-name=writer_model','-Cembed-bitcode=yes',P/'model.rs','-o',W/'libwriter_model.rlib'])
    results=[]
    for n in [1,2]:
        out=W/f'build{n}'; out.mkdir(exist_ok=True)
        run(flags+['-Clto=thin','-Ccodegen-units=4','-Csave-temps','--extern',f'writer_model={W}/libwriter_model.rlib',P/'probe.rs','--out-dir',out])
        found=[]
        for path in out.glob('*.rcgu.o'):
            e=ELFFile(io.BytesIO(path.read_bytes())); syms=e.get_section_by_name('.symtab')
            for s in syms.iter_symbols():
                if s['st_info']['type']!='STT_FUNC' or '2go' not in s.name:continue
                sec=e.get_section(s['st_shndx']); body=sec.data()[s['st_value']:s['st_value']+s['st_size']]; rels=[]
                for rs in e.iter_sections():
                    if not isinstance(rs,RelocationSection) or rs['sh_info']!=s['st_shndx']:continue
                    for r in rs.iter_relocations():
                        sym=syms.get_symbol(r['r_info_sym'])
                        rels.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
                                     'symbol':sym.name or e.get_section(sym['st_shndx']).name})
                found.append((body,rels))
        assert len(found)==1; results.append(found[0])
    assert results[0]==results[1]
    body,rels=results[0]
    # Compare every compiler call to its corresponding target edge, without placing or masking bytes.
    mapping={'u32$u20$as':0x5821f30,'m_callees..Big0':0x581f160,'m_callees..State4e09':0x4e09fe0,
             'varint_usize':0x5822910,'OutHash32':0x5822260,'encode_slice432':0x4fb5fb0,
             'memcpy':0x64df508,'reserve21do_reserve':0x5963a10}
    cr=[r for r in rels if r['type'] in (4,9)]
    assert len(cr)==len(calls)
    for r,(site,dst) in zip(cr,calls):
        destinations=[v for k,v in mapping.items() if k in r['symbol']]
        assert destinations==[int(dst,16)],(r,dst)
        r['corresponding_target_call']=site; r['corresponding_target_destination']=dst
    save('compiled.hex',body.hex()+'\n')
    save('comparison.json',{'target_length':len(target),'compiled_length':len(body),'compiled_sha256':digest(body),
       'two_builds_equal':True,'raw_equal':body==target,'comparison_mode':'extent-mismatch' if len(body)!=len(target) else 'raw',
       'masks':[],'relocations':rels,'mapped_call_edges':len(cr),
       'source_sha256':{n:digest((P/n).read_bytes()) for n in ['model.rs','probe.rs']}})
    print(f'COMPILER: two equal {len(body)}-byte bodies versus {len(target)} target bytes; {len(rels)} original relocations, {len(cr)} call edges mapped; raw equal={body==target}')

def rust_checks():
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(W/'cargo'))
    summaries=[]
    for profile in ['debug','release']:
        extra=['--release'] if profile=='release' else []
        run(['cargo','+1.95.0','build','--offline','--locked','--manifest-path','src/bincode-fork/Cargo.toml']+extra,env=env)
        lib=W/f'cargo/{profile}/libbincode_fork.rlib'; deps=W/f'cargo/{profile}/deps'
        flags=['rustc','+1.95.0','--edition=2024','-Cpanic=abort','--extern',f'bincode_fork={lib}','-L',f'dependency={deps}']
        out=W/f'checks-{profile}'
        run(flags+[P/'checks.rs','-o',out]); report=run([out]).stdout.strip(); print(profile+': '+report); summaries.append(report)
    # Compile each mutated production implementation against the very same fixture checks.
    source=SOURCE.read_text(encoding="utf-8").split('/// Wire projection of the twelve-way writer')[1]
    source='/// Wire projection of the twelve-way writer'+source
    mutations={
      'wrong_tag':('Self::V5 => e.write_u32(5)','Self::V5 => e.write_u32(6)'),
      'omit_byte_length':('e.write_usize(bytes.len())?;',''),
      'field_order':('e.write_usize(*number)?;\n                e.write_bytes(*fixed)?;', 'e.write_bytes(*fixed)?;\n                e.write_usize(*number)?;'),
      'ignore_error':('e.write_u32(1)?;','let _ = e.write_u32(1);'),
      'truncate_raw8':('e.write_bytes(bytes) }','e.write_bytes(&bytes[..7]) }'),
    }
    for name,(old,new) in mutations.items():
        assert old in source,name
        altered=source.replace(old,new,1)
        check=(P/'checks.rs').read_text(encoding="utf-8").replace('use bincode_fork::forward::Envelope12;','use candidate::Envelope12;')
        check+='\nmod candidate { use bincode_fork::{Encode, EncodeError, EncoderImpl, Writer};\n'+altered+'\n}\n'
        path=W/f'mutation_{name}.rs'; path.write_text(check, encoding="utf-8"); out=W/f'mutation_{name}'
        run(flags+[path,'-o',out]); p=run([out],ok=False); assert p.returncode!=0,name
    print('MUTATIONS: 5 compiled production changes rejected')
    return summaries

def main():
    W.mkdir(parents=True,exist_ok=True)
    body,calls=static(); compile_probe(body,calls); reports=rust_checks()
    save('validation.json',{'target_sha256':SHA,'rustc':run(['rustc','+1.95.0','--version']).stdout.strip(),
       'readelf':run(['readelf','--version']).stdout.splitlines()[0],
       'python':sys.version.split()[0], 'capstone':__import__('capstone').__version__, 'pyelftools':__import__('elftools').__version__,'production_source_sha256':digest(SOURCE.read_bytes()),
       'fixture_results':reports,'production_mutations_rejected':5,
       'target_executed':False,'normalization_masks':[]})
    print('PASS: replay complete; no full identity or gate claim')
if __name__=='__main__': main()
