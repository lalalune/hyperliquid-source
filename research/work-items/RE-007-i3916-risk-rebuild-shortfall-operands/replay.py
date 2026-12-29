#!/usr/bin/env python3
"""Static, no-network #115 shortfall relocation proof. MIT. No required args."""
import hashlib, io, json, os, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x3bebd70,0x3bec0f2
CRATE=ROOT/'src/node115-risk-initial-shortfall'
MD=Cs(CS_ARCH_X86,CS_MODE_64); MD.detail=True

def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
def run(cmd,**kw):
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,**kw)
    require(r.returncode==0,'command failed: '+repr(cmd)+'\n'+r.stdout)
    return r.stdout

def elf(data): return ELFFile(io.BytesIO(data))
def read(e,va,n):
    if not hasattr(e,'_loads'):
        e._loads=[(s['p_vaddr'],s.data()) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
    for base,data in e._loads:
        if base<=va and va+n<=base+len(data): return data[va-base:va-base+n]
    raise ValueError('unmapped VA '+hex(va))
def decode(b,va):
    ins=list(MD.disasm(b,va)); require(sum(i.size for i in ins)==len(b),'incomplete decode'); return ins

def source_record(e,s):
    if s['st_shndx']=='SHN_UNDEF': return {'symbol':s.name}
    sec=e.get_section(s['st_shndx']); b=sec.data()[s['st_value']:]
    rs=e.get_section_by_name('.rela'+sec.name)
    if rs and len(b)==24:
        r=list(rs.iter_relocations()); require(len(r)==1 and r[0]['r_offset']==0,'source location pointer')
        z=e.get_section_by_name('.symtab').get_symbol(r[0]['r_info_sym'])
        ptr=z['st_value']+r[0]['r_addend']; size,line,col=struct.unpack_from('<QII',b,8)
        path=e.get_section(z['st_shndx']).data()[ptr:ptr+size].decode()
        return {'location':[path,line,col]}
    return {'data':b.hex()}

def build(where):
    env=dict(os.environ,CARGO_HOME=str(where/'home'),CARGO_TARGET_DIR=str(where/'target'),CARGO_BUILD_JOBS='2',CARGO_INCREMENTAL='0',RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps')
    (where/'home').mkdir()
    run(['cargo','+1.95.0','rustc','--offline','--locked','--release','--manifest-path',str(CRATE/'Cargo.toml'),'--bin','risk_initial_shortfall','--','-Clinker=true'],env=env,cwd=ROOT)
    found=[]
    for p in (where/'target/release/deps').glob('*.margin-*.rcgu.o.rcgu.o'):
        e=elf(p.read_bytes()); sy=e.get_section_by_name('.symtab')
        for s in sy.iter_symbols():
            if 'initial_shortfall' not in s.name or s['st_info']['type']!='STT_FUNC': continue
            sec=e.get_section(s['st_shndx']); b=sec.data()[s['st_value']:s['st_value']+s['st_size']]
            frame_relocs=e.get_section_by_name('.rela.eh_frame')
            frame_offsets={r['r_offset']-8 for r in frame_relocs.iter_relocations() if sy.get_symbol(r['r_info_sym'])['st_shndx']==s['st_shndx']}
            frames=[f for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE) and f.offset in frame_offsets]
            require(len(frames)==1 and frames[0]['address_range']==len(b),'source full FDE')
            rr=[]
            for rs in e.iter_sections():
                if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx']:
                    for r in rs.iter_relocations():
                        z=sy.get_symbol(r['r_info_sym'])
                        rr.append({'offset':r['r_offset']-s['st_value'],'kind':r['r_info_type'],'addend':r['r_addend'],'source':source_record(e,z)})
            found.append((b,rr))
    require(len(found)==1,'unique source function'); return found[0]

# Roles are bound from other complete FDEs, not from the scored body.
# (source field, kind, witness FDE, witness instruction, source semantic role)
ROLES=[
 (358,4,0x3beb980,0x3bebb05,'iterator'),
 (581,2,0x3beb980,0x3bebc61,'add'),
 (590,9,0x3beb700,0x3beb817,'event'),
 (653,2,0x3beb700,0x3beb80a,'sub'),
 (659,9,0x3beb700,0x3beb817,'event'),
 (700,2,0x3beb980,0x3bebc61,'add'),
 (709,9,0x3beb700,0x3beb817,'event'),
 (756,2,0x448b800,0x448b949,'isolated_add'),
 (765,9,0x3beb700,0x3beb817,'event'),
 (784,2,0x3beb700,0x3beb924,'message'),
 (791,2,0x3beb700,0x3beb92b,'vtable'),
 (798,2,0x3beb700,0x3beb932,'convert'),
 (814,9,0x3beb700,0x3beb943,'result_unwrap'),
 (872,2,0x448b800,0x448b928,'product'),
 (878,9,0x448b800,0x448b92f,'option_unwrap'),
 (885,2,0x3beb700,0x3beb962,'oracle'),
 (894,9,0x3beb700,0x3beb96c,'bounds'),
]
LOCATIONS={
 'add':(['margin/src/qty.rs',34,26],['l1/src/qtys/mod.rs',834,1]),
 'sub':(['margin/src/qty.rs',75,26],['l1/src/qtys/impl_ntl.rs',70,1]),
 'isolated_add':(['margin/src/shortfall.rs',25,28],['l1/src/qtys/impl_ntl.rs',70,1]),
 'convert':(['margin/src/qty.rs',85,38],['l1/src/qtys/mod.rs',847,1]),
 'product':(['margin/src/shortfall.rs',48,18],['l1/src/clearinghouse/position.rs',204,57]),
 'oracle':(['margin/src/oracle.rs',15,18],['l1/src/clearinghouse/oracle/oracle.rs',433,18]),
}

def check_source(r,role):
    s=r['source']
    if role in LOCATIONS: require(s=={'location':LOCATIONS[role][0]},'source Location '+role)
    elif role=='message': require(bytes.fromhex(s['data'])==b'called `Result::unwrap()` on an `Err` value','source panic message')
    elif role=='vtable': require(bytes.fromhex(s['data'])==struct.pack('<QQQQ',0,0,1,0),'source debug vtable header')
    else:
        n=s.get('symbol','')
        terms={'iterator':['5btree3map','4Iter','8Position','4next'],'event':['4book5event'],'result_unwrap':['6result13unwrap_failed'],'option_unwrap':['6option13unwrap_failed'],'bounds':['18panic_bounds_check']}[role]
        require(all(t in n for t in terms),'source symbol '+role)

def bind(e,fdes,rr):
    if not hasattr(e,'_relative'):
        e._relative={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    dynamic=e._relative
    output=[]
    for r,(off,kind,start,pc,role) in zip(rr,ROLES):
        require((r['offset'],r['kind'],r['addend'])==(off,kind,-4),'source relocation schema')
        check_source(r,role)
        require(not START<=pc<END,'witness overlaps scored body')
        stream={i.address:i for i in decode(read(e,start,fdes[start]-start),start)}
        i=stream[pc]
        if kind==4:
            require(i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM,'direct witness')
            dest=i.operands[0].imm; require(dest in fdes,'helper FDE')
        else:
            op=i.operands[-1]; require(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP,'RIP witness')
            require(i.mnemonic==('call' if kind==9 else 'lea'),'witness instruction class')
            dest=i.address+i.size+op.mem.disp
        info={'offset':off,'kind':kind,'addend':-4,'role':role,'destination':dest,'witness_fde':[start,fdes[start]],'witness_pc':pc,'witness_hex':i.bytes.hex()}
        if kind==9:
            pointee=dynamic[dest]; require(pointee in fdes,'GOT pointee FDE'); info['pointee_fde']=[pointee,fdes[pointee]]
        if role in LOCATIONS:
            raw=read(e,dest,24); ptr=dynamic[dest]; size,line,col=struct.unpack_from('<QII',raw,8)
            path=read(e,ptr,size).decode(); expected=LOCATIONS[role][1]
            require(path.endswith(expected[0]) and [line,col]==expected[1:],'target Location '+role+': '+repr([path,line,col]))
            info['target_location']=[path,line,col]; info['location_hex']=raw.hex(); info['path_va']=ptr
        elif role=='message': require(read(e,dest,43)==b'called `Result::unwrap()` on an `Err` value','target message')
        elif role=='vtable':
            require(read(e,dest,24)==struct.pack('<QQQ',0,0,1),'target vtable header')
            require(dynamic[dest+24] in fdes,'debug method FDE'); info['debug_method']=dynamic[dest+24]
        output.append(info)
    require(len(rr)==len(ROLES),'relocation count')
    return output

def place(body,bindings):
    require(len(body)==END-START,'complete source extent')
    out=bytearray(body)
    for r in bindings:
        o=r['offset']; require(body[o:o+4]==b'\0'*4,'nonzero source RELA field')
        struct.pack_into('<i',out,o,r['destination']+r['addend']-(START+o))
    return bytes(out)

def main():
    inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for name,h in inputs['source_sha256'].items(): require(digest((ROOT/name).read_bytes())==h,'source digest '+name)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(digest(data)==SHA,'target digest')
    e=elf(data)
    fdes={f['initial_location']:f['initial_location']+f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    require(fdes[START]==END,'target full FDE')
    work=ROOT/'work'; work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='w24-shortfall-',dir=work) as td:
        d=Path(td); (d/'a').mkdir(); (d/'b').mkdir()
        body,rr=build(d/'a'); b2,r2=build(d/'b')
        require(body==b2 and rr==r2,'two build determinism')
        bindings=bind(e,fdes,rr) # All bindings freeze before reading scored .text.
        placed=place(body,bindings)
        target=read(e,START,END-START)
        require(placed==target,'raw relocated comparison')
        instructions=decode(target,START)
        boundaries={i.address for i in instructions}
        edges=[(i.address,i.operands[0].imm) for i in instructions if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM]
        require(all(t in boundaries for _,t in edges),'branch escapes function or instruction boundary')
        rejected=0
        def rejects(fn):
            nonlocal rejected
            try: fn()
            except (ValueError,KeyError,struct.error): rejected+=1; return
            raise ValueError('corruption accepted')
        for j in range(len(bindings)):
            bad=[dict(x) for x in bindings]; bad[j]['destination']+=8
            rejects(lambda:require(place(body,bad)==target,'changed binding'))
            badrr=json.loads(json.dumps(rr)); badrr[j]['kind']=0
            rejects(lambda:bind(e,fdes,badrr))
        for j in range(len(body)):
            bad=bytearray(placed); bad[j]^=1
            rejects(lambda:require(bytes(bad)==target,'changed byte'))
        rejects(lambda:place(body[:-1],bindings)); rejects(lambda:place(body+b'\0',bindings))
        for j in range(len(rr)):
            badrr=json.loads(json.dumps(rr)); badrr[j]['source']={'symbol':'wrong'}
            rejects(lambda:bind(e,fdes,badrr))
        # Reverse actual ELF relocations, retaining every unrelocated compiler byte.
        undone=bytearray(placed)
        for r in bindings: undone[r['offset']:r['offset']+4]=b'\0'*4
        require(bytes(undone)==body,'relocation reversibility')
        result={'target_sha256':SHA,'target_fde':[START,END],'source_sha256':digest(body),'placed_sha256':digest(placed),'raw_equal_before':sum(a==b for a,b in zip(body,target)),'raw_equal_after':len(body),'instructions':len(instructions),'branches':len(edges),'relocations':bindings,'rejected_controls':rejected}
        expected=P/'comparison.json'
        if expected.exists(): require(json.loads(expected.read_text(encoding="utf-8"))==result,'record drift')
        else:
            expected.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
            (P/'compiler.hex').write_text(body.hex()+'\n', encoding="utf-8")
            (P/'placed.hex').write_text(placed.hex()+'\n', encoding="utf-8")
        require(bytes.fromhex((P/'compiler.hex').read_text(encoding="utf-8"))==body,'retained compiler output')
        require(bytes.fromhex((P/'placed.hex').read_text(encoding="utf-8"))==placed,'retained placed output')
        tests=run(['cargo','+1.95.0','test','--offline','--locked','--manifest-path',str(P/'Cargo.toml')],env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(d/'tests')),cwd=ROOT)
        require('5 passed; 0 failed' in tests,'boundary test count')
        print('PASS five Rust boundary tests, including 5040 matrix cases')
        print(json.dumps({k:v for k,v in result.items() if k!='relocations'},indent=2))
        print('PASS two clean builds; 17 disjoint bindings; no masks; no target execution')
if __name__=='__main__': main()
