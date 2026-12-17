"""MIT. Offline static comparison plus execution of authored Rust only.

No arguments needed; output is deterministic and tracked files are read-only.
"""
from pathlib import Path
import hashlib, io, json, struct, subprocess as sp, tempfile
import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c201e0, 0x3c20385
MASKS = [0xea,0xf0,0x106,0x10c,0x192,0x1a1]
DESTS = [0x6476a48,0x64df830,0x64768d8,0x64df830,0x6476678,0x64df620]
M = (1<<64)-1
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64); md.detail = True

def sha(data): return hashlib.sha256(data).hexdigest()
def demand_failure(fn):
    try: fn()
    except (AssertionError, ValueError): return
    raise AssertionError('corruption accepted')

def compare(source, target, rels):
    assert len(source) == len(target) == 421
    assert [r[0] for r in rels] == MASKS
    assert [r[1] for r in rels] == [2,9,2,9,2,9]
    for n,(offset,_,symbol,addend) in enumerate(rels):
        assert addend == -4
        assert source[offset:offset+4] == bytes(4)
        assert START+offset+4+struct.unpack_from('<i',target,offset)[0] == DESTS[n]
        if n in (1,3): assert symbol.endswith('6option13unwrap_failed')
        elif n == 5: assert symbol.endswith('9panicking18panic_bounds_check')
        else: assert symbol.startswith('.data.rel.ro.')
    masked = {k for p in MASKS for k in range(p,p+4)}
    assert all(x==y for k,(x,y) in enumerate(zip(source,target)) if k not in masked)
    code = list(md.disasm(target,START))
    assert sum(i.size for i in code)==421
    boundaries = {i.address for i in code}
    edges=[]
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            assert i.operands[0].imm in boundaries
            edges.append([hex(i.address),hex(i.operands[0].imm)])
    return edges

def oracle(a,b,size,wei,mode):
    if mode==1: return 'pair'
    if mode==2: return 'token'
    if wei<size: return 'underflow'
    if wei-size>19: return 'power'
    d=10**(wei-size); wide=a*b
    if wide>M:
        # Express early truncation as a loss from the exact wide product.
        if a%d==0 or b%d==0: loss=0
        else: loss=(max(a,b)%d)*min(a,b)
        result=(wide-loss)//d
    else: result=wide//d
    return str(result if result<=M else 0)

def corpus():
    rows=[]
    for size in range(256):
        for wei in range(256): rows.append((M,11,size,wei,0))
    for n in range(20):
        d=10**n
        values=sorted({0,1,2,9,10,11,(1<<32)-1,1<<32,(1<<32)+1,M-1,M,d-1,d,min(M,d+1),M//d,max(0,M//d-1),min(M,M//d+1)})
        for a in values:
            for b in values: rows.append((a,b,0,n,0))
    state=0x5d7284ab9127
    for i in range(4096):
        state=(state*6364136223846793005+1442695040888963407)&M
        a=state
        state=(state*6364136223846793005+1442695040888963407)&M
        rows.append((a,state,0,i%20,0))
    for mode in (1,2):
        for a,b in ((0,0),(0,M),(M,0),(M,M)):
            for size,wei in ((0,0),(255,0),(0,255)): rows.append((a,b,size,wei,mode))
    return rows

def main():
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
    e=ELFFile(io.BytesIO(blob))
    def read(va,size):
        for s in e.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+size<=s['sh_addr']+s['sh_size']:
                p=s['sh_offset']+va-s['sh_addr'];return blob[p:p+size]
        raise AssertionError(hex(va))
    fdes={(f['initial_location'],f['initial_location']+f['address_range']) for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    assert (START,END) in fdes
    target=read(START,END-START)
    assert sha(target)=='62c13195f03a5f6849942b582d8b680876afc50115615b4bda261f73af00e443'
    dynamic={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    locations=[]
    for address,line,column in [(0x6476a48,1206,57),(0x64768d8,119,33),(0x6476678,590,25)]:
        raw=read(address,24);ptr,length,l,c=struct.unpack('<QQII',raw)
        assert (l,c)==(line,column)
        ptr=dynamic[address];assert ptr==0x432b6f
        path=read(ptr,length).decode();assert path.endswith('l1/src/spot_meta.rs')
        locations.append([hex(address),path,line,column,raw.hex()])
    callees=[]
    for slot in (0x64df830,0x64df620):
        addr=dynamic[slot];assert addr=={0x64df830:0x1680c10,0x64df620:0x1680cbf}[slot]
        bounds=[(a,b) for a,b in fdes if a==addr];assert len(bounds)==1
        callees.append([hex(slot),hex(addr),hex(bounds[0][1]),sha(read(addr,bounds[0][1]-addr))])
    # Independent dependency controls reject altered Location fields/addends.
    def dependency_check(reader, reloc):
        for address,line,column in [(0x6476a48,1206,57),(0x64768d8,119,33),(0x6476678,590,25)]:
            assert reloc[address]==0x432b6f
            assert struct.unpack('<QQII',reader(address,24))==(0,19,line,column)
        for slot,addr,digest in [(0x64df830,0x1680c10,'6c62896561a5c8454ceb1945a882a798dcaefe52e78852cbbfee08835a16a81e'),(0x64df620,0x1680cbf,'227002bf18fe9ea4b27d659dabdfb57c2955b49007936198510e40007033c84d')]:
            assert reloc[slot]==addr
            end=next(b for a,b in fdes if a==addr)
            assert sha(reader(addr,end-addr))==digest
    dependency_check(read,dynamic)
    for address in (0x6476a48,0x64768d8,0x6476678,0x64df830,0x64df620):
        corrupted=dict(dynamic);corrupted[address]^=1
        demand_failure(lambda:dependency_check(read,corrupted))
    def bad_location(va,size):
        data=read(va,size)
        if va==0x6476a48:
            data=bytearray(data);data[16]^=1;data=bytes(data)
        return data
    demand_failure(lambda:dependency_check(bad_location,dynamic))
    print('dependency_controls rejected 5 redirected RELATIVE addends and changed panic line')
    # Candidate direct calls are validated against a decoded enclosing FDE.
    text=e.get_section_by_name('.text');data=text.data();base=text['sh_addr'];calls=[]
    at=data.find(b'\xe8')
    while at!=-1:
        if at+5<=len(data) and base+at+5+struct.unpack_from('<i',data,at+1)[0]==START:
            va=base+at
            owners=[(a,b) for a,b in fdes if a<=va<b]
            for a,b in owners:
                ins={i.address:i for i in md.disasm(read(a,b-a),a)}
                if va in ins and ins[va].mnemonic=='call':calls.append([hex(va),hex(a),hex(b)])
        at=data.find(b'\xe8',at+1)
    print('target',SHA,'FDE',hex(START),hex(END),'body_sha256',sha(target))
    print('tools',sp.check_output(['rustc','--version'],text=True).strip(),'capstone',cs.__version__)
    print('locations',json.dumps(locations));print('panic_callees',json.dumps(callees));print('direct_callers',json.dumps(calls))
    flags=['rustc','--edition=2024','--crate-type=lib','--crate-name=product_probe','-O','-Coverflow-checks=yes','-Ccodegen-units=1','--emit=obj']
    print('flags',' '.join(flags))
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='scaled-product-',dir=ROOT/'work') as t:
        temp=Path(t);obj=temp/'probe.o';objects=[]
        for _ in range(2):
            sp.run(flags+[str((HERE/'probe.rs').relative_to(ROOT)),'-o',str(obj)],check=True,cwd=ROOT)
            objects.append(obj.read_bytes())
        assert objects[0]==objects[1]
        o=ELFFile(io.BytesIO(objects[0]));source=o.get_section_by_name('.text.scaled_product').data()
        rel=o.get_section_by_name('.rela.text.scaled_product');syms=o.get_section(rel['sh_link']);rels=[]
        for r in rel.iter_relocations():
            symbol=syms.get_symbol(r['r_info_sym']);name=symbol.name
            if not name: name=o.get_section(symbol['st_shndx']).name
            rels.append((r['r_offset'],r['r_info_type'],name,r['r_addend']))
        edges=compare(source,target,rels)
        print('objects_identical',sha(objects[0]));print('compiler_body_sha256',sha(source))
        print('compiler_hex',source.hex());print('target_hex',target.hex());print('relocations',json.dumps(rels));print('CFG_edges',json.dumps(edges))
        for side in range(2):
            for pos in range(421):
                mutated=bytearray(source if side==0 else target);mutated[pos]^=1
                demand_failure(lambda:compare(mutated if side==0 else source,mutated if side==1 else target,rels))
        demand_failure(lambda:compare(source,target[1:],rels))
        changed=list(rels);changed[1]=(changed[1][0],changed[1][1],'wrong_call_target',-4)
        demand_failure(lambda:compare(source,target,changed))
        print('controls rejected all 842 single-byte low-bit mutations, shifted extent, wrong compiler call symbol')
        print('comparison full 421-byte body; 397/397 non-relocation bytes equal; 24 operand bytes qualified; raw_equal',sum(a==b for a,b in zip(source,target)))
        sp.run(['cargo','build','--offline','--locked','-j','2','--manifest-path',str(ROOT/'src/node115-assets/Cargo.toml'),'--target-dir',str(temp/'cargo')],check=True,cwd=ROOT,stdout=sp.DEVNULL)
        library=temp/'cargo/debug/libnode115_assets.rlib'
        sp.run(['rustc','--edition=2024','-O','-Coverflow-checks=yes',str((HERE/'driver.rs').relative_to(ROOT)),'--extern',f'node115_assets={library}','-L',f'dependency={temp}/cargo/debug/deps','-o',str(temp/'driver')],check=True,cwd=ROOT)
        rows=corpus();payload=''.join(' '.join(map(str,row))+'\n' for row in rows)
        expected=[oracle(*row) for row in rows]
        actual=sp.check_output([str(temp/'driver')],input=payload,text=True).splitlines()
        assert actual==expected
        mismatches={'wide_then_divide':0,'always_divide_first':0,'divide_smaller':0}
        branches=set()
        for (a,b,s,w,mode),result in zip(rows,expected):
            if not result.isdecimal(): continue
            d=10**(w-s);wide=a*b
            branches.add('fit' if wide<=M else 'first_exact' if a%d==0 else 'second_exact' if b%d==0 else 'larger')
            for key,n in [('wide_then_divide',wide//d),('always_divide_first',(a//d)*b),('divide_smaller',(min(a,b)//d)*max(a,b))]:
                if str(n if n<=M else 0)!=result:mismatches[key]+=1
        assert branches=={'fit','first_exact','second_exact','larger'} and all(mismatches.values())
        print('cases',len(rows),'input_sha256',sha(payload.encode()),'result_sha256',sha(('\n'.join(expected)+'\n').encode()))
        print('semantic_mutants_rejected',json.dumps(mismatches,sort_keys=True),'branches',sorted(branches))
        print('sample_loss',json.dumps({'a':(1<<63)+1,'b':3,'exponent':1,'native_rule':oracle((1<<63)+1,3,0,1,0),'wide_quotient':((1<<63)+1)*3//10}))
    print('source_hashes',json.dumps({p:sha((ROOT/p).read_bytes()) for p in ['src/node115-assets/src/scaled_product.rs','src/node115-assets/src/meta.rs','src/node115-assets/src/lib.rs']},sort_keys=True))

if __name__=='__main__':main()
