#!/usr/bin/env python3
"""Static #115 comparison and authored Rust tests; never executes target code."""
import hashlib, io, json, os, pathlib, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x2506ac0
SIZE=144
RECORD=sys.argv[1:]==['--record']

def require(ok,label):
    if not ok: raise ValueError(label)
def digest(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.run(list(map(str,args)),check=True,**kw)
def body_at(elf,address,size):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=address and address+size<=s['p_vaddr']+s['p_filesz']:
            return s.data()[address-s['p_vaddr']:address-s['p_vaddr']+size]
    raise ValueError('unmapped body')
def object_function(path,needle):
    elf=ELFFile(io.BytesIO(path.read_bytes())); syms=elf.get_section_by_name('.symtab')
    matches=[s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and needle in s.name]
    require(len(matches)==1,'unique symbol '+needle)
    sym=matches[0]; index=sym['st_shndx']; sec=elf.get_section(index)
    begin=sym['st_value']; end=begin+sym['st_size']; code=sec.data()[begin:end]
    rels=[]
    for relsec in elf.iter_sections():
        if relsec['sh_type']=='SHT_RELA' and relsec['sh_info']==index:
            table=elf.get_section(relsec['sh_link'])
            for r in relsec.iter_relocations():
                if begin<=r['r_offset']<end:
                    s=table.get_symbol(r['r_info_sym']); name=s.name
                    if not name and s['st_info']['type']=='STT_SECTION': name=elf.get_section(s['st_shndx']).name
                    rels.append(dict(offset=r['r_offset']-begin,type=r['r_info_type'],addend=r['r_addend'],symbol=name))
    return code,rels

def resolve(code,rels,wrong=0):
    require(len(code)==SIZE,'complete source extent')
    require(len(rels)==2,'two source relocations')
    out=bytearray(code)
    for i,(r,offset,dest,needle) in enumerate(zip(rels,[0x54,0x8c],[0x2387b20,0x63f0a50],['next_key','_Unwind_Resume'])):
        require(r['offset']==offset and r['type']==4 and r['addend']==-4 and needle in r['symbol'],'relocation identity')
        require(code[offset:offset+4]==bytes(4),'unlinked field')
        out[offset:offset+4]=struct.pack('<i',dest+(1 if wrong==i+1 else 0)+r['addend']-(START+offset))
    return bytes(out)

def main():
    if not RECORD:
        for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            h,name=line.split('  ',1)
            require(digest((HERE/name).read_bytes())==h,'manifest '+name)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data)==PIN,'target digest')
    elf=ELFFile(io.BytesIO(data)); native=body_at(elf,START,SIZE)
    fdes={v['initial_location']:v for v in elf.get_dwarf_info().EH_CFI_entries() if isinstance(v,FDE)}
    require(fdes[START]['address_range']==SIZE,'full FDE')
    require(fdes[0x22bad90]['address_range']==510,'caller FDE')
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    ins=list(cs.disasm(native,START)); require(sum(i.size for i in ins)==SIZE,'complete decode')
    starts={i.address for i in ins}; branches=[]; calls=[]
    for i in ins:
        if i.mnemonic.startswith('j'):
            dest=int(i.op_str,16);require(dest in starts,'local CFG boundary');branches.append([hex(i.address),hex(dest)])
        if i.mnemonic=='call': calls.append([hex(i.address),i.op_str])
    require(calls==[['0x2506b13','0x2387b20'],['0x2506b4b','0x63f0a50']],'native call bindings')
    plt=body_at(elf,0x63f0a50,6)
    require(plt[:2]==b'\xff\x25','unwind PLT jump')
    slot=0x63f0a56+struct.unpack('<i',plt[2:])[0]
    bindings=[]
    for section in elf.iter_sections():
        if section['sh_type']=='SHT_RELA':
            table=elf.get_section(section['sh_link'])
            for r in section.iter_relocations():
                if r['r_offset']==slot:
                    bindings.append((r['r_info_type'],table.get_symbol(r['r_info_sym']).name))
    require(slot==0x64ee178 and bindings==[(7,'_Unwind_Resume')],'unwind JUMP_SLOT identity')
    xref=body_at(elf,0x22bae2d,5)
    require(xref[0]==0xe8 and 0x22bae32+struct.unpack('<i',xref[1:])[0]==START,'history projector xref')
    overlap=json.loads((HERE/'focused-records.json').read_text(encoding="utf-8"))
    for r in overlap['reused_records']:
        require(digest(body_at(elf,r['start'],r['end']-r['start']))==r['target_body_sha256'],'focused dependency body')
    tools={name:subprocess.check_output(cmd,text=True).strip() for name,cmd in {
        'rustc':['rustc','+1.95.0','--version'], 'objdump':['objdump','--version']}.items()}
    require(tools['rustc'].startswith('rustc 1.95.0 '),'compiler pin')
    scratch=ROOT/'work';scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='key-fill-',dir=scratch) as temp:
        temp=pathlib.Path(temp)
        objects=[]
        for n in ['a','b']:
            d=temp/n;d.mkdir(); src=d/'candidate.rs';src.write_bytes((HERE/'candidate.rs').read_bytes())
            obj=d/'candidate.o'
            run(['rustc','+1.95.0','--edition=2021','--crate-name=key_fill','--crate-type=lib','-C','opt-level=3','-C','codegen-units=1','--emit=obj','--remap-path-prefix',str(d)+'=/evidence',src,'-o',obj])
            objects.append(obj)
        require(objects[0].read_bytes()==objects[1].read_bytes(),'independent build equality')
        code,rels=object_function(objects[0],'9fill_keys')
        resolved=resolve(code,rels);require(resolved==native,'full resolved compiler equality')
        helper,hrels=object_function(objects[0],'8next_key')
        helper_native=body_at(elf,0x2387b20,fdes[0x2387b20]['address_range'])
        controls=0
        for j in range(SIZE):
            bad=bytearray(resolved);bad[j]^=1
            require(bytes(bad)!=native,'single-byte control');controls+=1
        for wrong in [1,2]: require(resolve(code,rels,wrong)!=native,'wrong call binding');controls+=1
        for bad in [code[:-1],code+b'\0']:
            try:resolve(bad,rels)
            except ValueError:controls+=1
            else:raise ValueError('extent control accepted')
        # Compile semantic mutations and demand Rust assertion failures, not crashes.
        source=(HERE/'candidate.rs').read_text(encoding="utf-8")
        mutants={
            'omit-length-store':source.replace('*self.length = self.filled;','*self.length = 0;'),
            'erase-last-byte':source.replace('std::ptr::copy_nonoverlapping(key, out, 1);','std::ptr::copy_nonoverlapping(key, out, 1); (*out)[19]=0;'),
            'skip-count':source.replace('sink.filled += 1;','sink.filled += 0;'),
        }
        for opt in [0,3]:
            exe=temp/f'tests-{opt}'
            run(['rustc','+1.95.0','--edition=2021','--test','-C',f'opt-level={opt}',HERE/'candidate.rs','-o',exe])
            run([exe,'--test-threads=1'])
        for name,mutant in mutants.items():
            src=temp/(name+'.rs');src.write_text(mutant, encoding="utf-8");exe=temp/name
            run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=3',src,'-o',exe])
            result=subprocess.run([str(exe),'--test-threads=1'],capture_output=True,text=True)
            require(result.returncode==101 and 'test result: FAILED' in result.stdout,'mutation rejected by test assertion '+name)
        report=dict(target_sha256=PIN,address=hex(START),end=hex(START+SIZE),fde_offset=fdes[START].offset,
                    cie_offset=fdes[START].cie.offset,fde_augmentation=fdes[START].augmentation_bytes.hex(),
                    target_body_sha256=digest(native),source_body_sha256=digest(code),object_sha256=digest(objects[0].read_bytes()),
                    length=SIZE,raw_equal_bytes=sum(a==b for a,b in zip(code,native)),resolved_equal_bytes=SIZE,
                    relocations=rels,branches=branches,calls=calls,xref=dict(address='0x22bae2d',hex=xref.hex()),
                    helper=dict(source_size=len(helper),target_size=len(helper_native),source_sha256=digest(helper),target_sha256=digest(helper_native),relocations=hrels),
                    controls=dict(byte_and_binding_and_extent=controls,rust_mutations=len(mutants)),compiler=tools['rustc'])
        if RECORD:
            require(not (HERE/'observations.json').exists(),'refuse overwrite')
            (HERE/'observations.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
            (HERE/'original.tsv').write_text(''.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}\n' for i in ins), encoding="utf-8")
            (HERE/'rebuilt.hex').write_text(code.hex()+'\n', encoding="utf-8")
            (HERE/'tools.txt').write_text('\n'.join(f'{k}: {v}' for k,v in tools.items())+'\n', encoding="utf-8")
        else:
            require(report==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'retained report and source drift')
            require(code.hex()==(HERE/'rebuilt.hex').read_text(encoding="utf-8").strip(),'fresh compiler bytes')
        print(json.dumps(report,indent=2))
        print('PASS: complete 144-byte body, real relocation binding; 3 Rust tests at each opt level; 3 rejected Rust mutants')
if __name__=='__main__':main()
