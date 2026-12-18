#!/usr/bin/env python3
"""MIT. Root-runnable, offline: static target reads; executes authored Rust only."""
from pathlib import Path
import hashlib, io, json, os, struct, subprocess as sp, sys
import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import asset_decimal_scale_115 as machine
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4217e60,0x4217f8b
M=(1<<64)-1
WORK=ROOT/'work/rounded-ratio-replay'
MASK=[0x4d,0x114,0x11a,0x121,0x127]
DEST=[0x64dfaf8,0x6476a48,0x64df830,0x64768d8,0x64df830]
def sha(b): return hashlib.sha256(b).hexdigest()
def reject(fn):
    try: fn()
    except (AssertionError,ValueError): return
    raise AssertionError('corruption accepted')
def run(args,**kw): return sp.run(args,cwd=ROOT,check=True,capture_output=True,**kw)
def source(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    sym=elf.get_section_by_name('.symtab')
    entry=next(s for s in sym.iter_symbols() if '13rounded_ratio' in s.name)
    section=elf.get_section(entry['st_shndx']); rows=[]
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==entry['st_shndx']:
            for r in s.iter_relocations():
                symbol=sym.get_symbol(r['r_info_sym'])
                name=symbol.name or elf.get_section(symbol['st_shndx']).name
                rows.append((r['r_offset'],r['r_info_type'],name,r['r_addend']))
    return section.data(),rows

def compare(body,target,rels):
    assert len(body)==len(target)==299
    assert [r[0] for r in rels]==MASK
    assert [r[1] for r in rels]==[9,2,9,2,9]
    assert rels[0][2]=='__udivti3'
    for i,(offset,kind,symbol,addend) in enumerate(rels):
        assert addend==-4 and body[offset:offset+4]==bytes(4)
        assert START+offset+4+struct.unpack_from('<i',target,offset)[0]==DEST[i]
        if i in (2,4): assert symbol.endswith('6option13unwrap_failed')
        if i in (1,3): assert symbol.startswith('.data.rel.ro.')
    masked={k for p in MASK for k in range(p,p+4)}
    assert all(x==y for k,(x,y) in enumerate(zip(body,target)) if k not in masked)

def helper_equal(a,b):
    assert a==b

def corpus():
    rows=[]
    for lo in range(256):
        for hi in range(256): rows.append((M,3,lo,hi,1,hi%2))
    for n in range(20):
        scale=10**n
        vals=sorted({0,1,2,9,10,11,(1<<32)-1,1<<32,(1<<32)+1,M//scale,min(M,M//scale+1),M-1,M})
        for x in vals:
            for d in sorted({1,2,3,scale,max(1,scale-1),min(M,scale+1),M}):
                for flag in (0,1): rows.append((x,d,0,n,1,flag))
    # Ceil crosses exactly 2^64 while floor is u64::MAX.
    rows.extend([((M*7+9)//10,7,0,1,1,f) for f in (0,1)])
    for idx in (4,M):
        for lo,hi in ((255,0),(0,255),(0,0)):
            rows.append((0,1,lo,hi,idx,1))
    state=0x4217e60
    for i in range(2048):
        state=(state*6364136223846793005+1442695040888963407)&M;x=state
        state=(state*6364136223846793005+1442695040888963407)&M
        rows.append((x,max(1,state),0,i%20,1,i%2))
    return rows

def oracle(row):
    x,d,lo,hi,idx,flag=row
    if idx>=4: return 'index'
    if not 0<=hi-lo<=19: return 'ladder'
    if d==0: return 'divide'
    p=x*10**(hi-lo);q=(p+d-1)//d if flag else p//d
    return str(q) if q<=M else 'overflow'

def main():
    WORK.mkdir(parents=True,exist_ok=True)
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
    elf=ELFFile(io.BytesIO(blob))
    def read(va,size):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+size<=s['sh_addr']+s['sh_size']:
                start=s['sh_offset']+va-s['sh_addr'];return blob[start:start+size]
        raise AssertionError(hex(va))
    fdes={(f['initial_location'],f['initial_location']+f['address_range']) for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    assert (START,END) in fdes
    target=read(START,END-START)
    dyn={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def deps(reader,reloc):
        assert reloc[0x64dfaf8]==0x63efec0 and reloc[0x64df830]==0x1680c10
        for addr,line,col in [(0x6476a48,1206,57),(0x64768d8,119,33)]:
            assert struct.unpack('<QQII',reader(addr,24))==(0,19,line,col)
            assert reloc[addr]==0x432b6f
            assert reader(reloc[addr],19).endswith(b'l1/src/spot_meta.rs')
    deps(read,dyn)
    for va in (0x64dfaf8,0x64df830,0x6476a48,0x64768d8):
        bad=dict(dyn);bad[va]^=1;reject(lambda:deps(read,bad))
    reject(lambda:deps(lambda va,n: bytes(n) if va==0x6476a48 else read(va,n),dyn))
    for number in (1,2):
        run(['rustc','+1.95.0','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1',str(HERE/'native.rs'),'-o',str(WORK/f'native{number}.o')])
    body,rels=source(WORK/'native1.o');body2,rels2=source(WORK/'native2.o')
    assert (body,rels)==(body2,rels2);compare(body,target,rels)
    masked={k for p in MASK for k in range(p,p+4)}
    for k in range(299):
        bad=bytearray(target);bad[k]^=1;reject(lambda:compare(body,bytes(bad),rels))
    reject(lambda:compare(body,read(START+1,299),rels))
    reject(lambda:compare(body,target,rels[:-1]))
    print('body: 299 bytes, 279/279 non-relocation equal, raw equal',sum(a==b for a,b in zip(body,target)))
    print('controls: all 299 target-byte flips, shifted range, omitted relocation, 4 redirected dependencies, changed Location rejected')
    print('target_body_sha256',sha(target),'source_body_sha256',sha(body))
    print('relocations',json.dumps(rels))
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    code=list(md.disasm(target,START));assert sum(i.size for i in code)==299
    boundaries={i.address for i in code};edges=[]
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in boundaries
            edges.append([hex(i.address),hex(i.operands[0].imm)])
    print('CFG',len(code),'instructions',json.dumps(edges))
    for va in (0x63efec0,0x1680c10):
        end=next(b for a,b in fdes if a==va)
        print('callee',hex(va),hex(end),sha(read(va,end-va)))
    # Decode enclosing FDE for a real direct caller, never infer xrefs from bytes alone.
    text=elf.get_section_by_name('.text');data=text.data();base=text['sh_addr'];calls=[]
    for a,b in sorted(fdes):
        if a<=0x4217e60<=b: continue
        if not (base<=a<b<=base+len(data)): continue
        segment=data[a-base:b-base]
        pos=segment.find(b'\xe8')
        while pos>=0:
            if pos+5<=len(segment) and a+pos+5+struct.unpack_from('<i',segment,pos+1)[0]==START:
                decoded=next((i for i in md.disasm(segment,a) if i.address==a+pos),None)
                if decoded and decoded.mnemonic=='call': calls.append([hex(a),hex(b),hex(a+pos)])
            pos=segment.find(b'\xe8',pos+1)
    assert calls; print('direct_xrefs',json.dumps(calls))
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(WORK/'cargo'))
    build=run(['cargo','+1.95.0','build','--manifest-path','src/node115-assets/Cargo.toml','--offline','--locked','-j2'],env=env)
    run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3',str(HERE/'driver.rs'),'--extern',f'node115_assets={WORK}/cargo/debug/libnode115_assets.rlib','-L',f'dependency={WORK}/cargo/debug/deps','-o',str(WORK/'driver')])
    linked=ELFFile(io.BytesIO((WORK/'driver').read_bytes()))
    builtin=next(s for s in linked.get_section_by_name('.symtab').iter_symbols() if s.name=='__udivti3')
    section=linked.get_section(builtin['st_shndx']);offset=builtin['st_value']-section['sh_addr']
    helper=section.data()[offset:offset+builtin['st_size']]
    assert (0x63efec0,0x63efec0+len(helper)) in fdes
    assert helper==read(0x63efec0,len(helper))
    for index in range(len(helper)):
        bad=bytearray(helper);bad[index]^=1
        reject(lambda:helper_equal(bytes(bad),read(0x63efec0,len(helper))))
    print('compiler-builtins __udivti3 complete FDE raw equal',len(helper),'sha256',sha(helper),'all single-byte flips rejected')
    assert oracle(((M*7+9)//10,7,0,1,1,0))==str(M)
    assert oracle(((M*7+9)//10,7,0,1,1,1))=='overflow'
    rows=corpus(); expected=[oracle(row) for row in rows]
    actual=run([str(WORK/'driver')],input=''.join(' '.join(map(str,row))+'\n' for row in rows).encode()).stdout.decode().splitlines()
    assert actual==expected
    print('Rust native/safe/bigint cases',len(rows),'output_sha256',sha(('\n'.join(actual)+'\n').encode()))
    # Existing MIT instruction evaluator, division is an explicitly modelled helper.
    image=machine.load_image();h=machine.Harness(image)
    subset=rows[65536:]+[rows[i] for i in range(0,65536,257)]+[(0,0,0,0,1,0)]
    for row in subset:
        x,d,lo,hi,idx,flag=row
        case=machine.mkcase(START,'rounded-ratio',x=x,d=d,lo=lo,hi=hi,idx=idx,flag=flag)
        _,result=h.run(case)
        got=result[1] if result[0]=='panic' else (str(result[2]) if result[1] else 'overflow')
        assert got==oracle(row),(row,result,oracle(row))
    print('static instruction cases',len(subset),'division hook: mathematical unsigned u128 quotient; no captured execution')
    print(run(['rustc','+1.95.0','--version']).stdout.decode().strip())
    print('capstone',cs.__version__)
if __name__=='__main__': main()
