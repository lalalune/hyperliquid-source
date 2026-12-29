#!/usr/bin/env python3
"""MIT. Static target comparison; execute only newly built owned Rust controls."""
import hashlib, io, json, os, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
WORK = ROOT / 'work/worker20-position-iterator-lto'
SOURCE = ROOT / 'research/work-items/RE-010-node115-exchange-funding/position-tree-iteration/positions.rs'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x45050e0, 0x450532c
MASKS = [(561,565),(567,571),(576,580),(582,586)]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); CS.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def require(x, message):
    if not x: raise ValueError(message)
def run(*args): return subprocess.check_output(list(map(str,args)), text=True).strip()
class Image:
    def __init__(self, path):
        self.blob=Path(path).read_bytes(); self.elf=ELFFile(io.BytesIO(self.blob))
        self.rels={r['r_offset']:r['r_addend'] for s in self.elf.iter_sections() if isinstance(s,RelocationSection) and s.is_RELA() for r in s.iter_relocations() if r['r_info_type']==8}
    def raw(self, va, size):
        for s in self.elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+size<=s['p_vaddr']+s['p_filesz']:
                off=va-s['p_vaddr']+s['p_offset'];return self.blob[off:off+size]
        raise ValueError('unmapped address')
    def symbol(self, suffix):
        syms=[s for s in self.elf.get_section_by_name('.symtab').iter_symbols() if s.name.endswith(suffix) and s['st_size']]
        require(len(syms)==1,'unique symbol '+suffix);return syms[0]
    def fde(self,start,end):
        _, fs=eh_frame_records(self.blob,sections(self.blob))
        rows=[f for f in fs if f['start']==start and f['end']==end]
        require(len(rows)==1,'complete FDE'); return rows[0]

def masked(b, masks=MASKS):
    b=bytearray(b)
    for a,z in masks: b[a:z]=b'\0'*(z-a)
    return bytes(b)
def rows(b,addr):
    r=list(CS.disasm(b,addr));require(sum(x.size for x in r)==len(b),'complete disassembly');return r
def graph(b,addr):
    ins=rows(b,addr);bounds={i.address for i in ins};edges=[];rip=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM and i.operands[0].imm in bounds,'internal branch boundary')
            edges.append([i.address-addr,i.mnemonic,i.operands[0].imm-addr])
        for o in i.operands:
            if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP: rip.append([i.address-addr,i.mnemonic,i.address+i.size+o.mem.disp])
    require(len(rip)==4,'exact four RIP dependencies');return edges,rip

def bindings(img, addr):
    b=img.raw(addr,588); _,rip=graph(b,addr);result=[]
    for n in [0,2]:
        loc=rip[n][2];got=rip[n+1][2];callee=img.rels[got]
        raw=img.raw(loc,24); path=img.raw(img.rels[loc],int.from_bytes(raw[8:16],'little'))
        # The pointer is relocated separately; remaining 16 bytes are length/line/column.
        helper=img.raw(callee,25)
        require(helper[7:10]==bytes.fromhex('488d3d') and helper[14:21]==bytes.fromhex('be2b000000ff15'),'unwrap helper structure')
        message=callee+14+int.from_bytes(helper[10:14],'little',signed=True)
        panic_got=callee+25+int.from_bytes(helper[21:25],'little',signed=True)
        result.append({'location':hex(loc),'got':hex(got),'callee':hex(callee),'path':path.decode(), 'location_words':raw[8:].hex(), 'helper_invariants':masked(helper,[(10,14),(21,25)]).hex(),'message':img.raw(message,43).decode(),'panic':hex(img.rels[panic_got])})
    return result

def semantic_bindings(x):
    return [{k:v for k,v in r.items() if k not in ['location','got','callee','panic']} for r in x]
def reject(label, fn):
    try: fn()
    except (ValueError,AssertionError): return label
    raise AssertionError('accepted control '+label)

def main():
    WORK.mkdir(parents=True,exist_ok=True)
    target=Image('artifacts/node/115/hl-node');require(sha(target.blob)==PIN,'target digest')
    body=target.raw(START,END-START); fde=target.fde(START,END)
    text=target.elf.get_section_by_name('.text');require(text['sh_flags']&4 and text['sh_addr']<=START<END<=text['sh_addr']+text['sh_size'],'executable membership')
    # Confirm the actual settlement caller rather than inferring ownership from names.
    caller=target.raw(0x4205370,0x4205dde-0x4205370);cfde=target.fde(0x4205370,0x4205dde)
    call=next(i for i in rows(caller,0x4205370) if i.address==0x42054ff)
    require(call.mnemonic=='call' and call.operands[0].imm==START,'settlement call target')
    builds=[]; controls=[]; test_outputs=[]; object_relocs=None
    for name in ['a','b']:
        d=WORK/name;d.mkdir(exist_ok=True)
        run('rustc','+1.95.0','--edition=2021','-O','-Cembed-bitcode=yes','-Ccodegen-units=16','--crate-type=rlib',SOURCE,'-o',d/'libpositions.rlib')
        run('rustc','+1.95.0','--edition=2021','-O','-Clto=thin','-Csave-temps',HERE/'driver.rs','--extern',f'positions={d}/libpositions.rlib','-o',d/'probe')
        img=Image(d/'probe');sym=img.symbol('next_position');a=sym['st_value'];size=sym['st_size']
        require(size==588,'ThinLTO full extent');img.fde(a,a+size);compiled=img.raw(a,size)
        require(masked(compiled)==masked(body),'all nonrelocation bytes equal')
        require(graph(compiled,a)[0]==graph(body,START)[0],'complete CFG agreement')
        tb=bindings(target,START);sb=bindings(img,a)
        require(semantic_bindings(tb)==semantic_bindings(sb),'panic location/helper/data closure')
        for x in tb: require(x['callee']=='0x1680c10' and x['panic']=='0x1680e60','target callee chain')
        for x in sb:
            require(int(x['callee'],16)==img.symbol('option13unwrap_failed')['st_value'],'source unwrap callee')
            require(int(x['panic'],16)==img.symbol('9panicking5panic')['st_value'],'source panic callee')
        objects=[]
        for p in d.glob('*.o'):
            e=ELFFile(io.BytesIO(p.read_bytes()));st=e.get_section_by_name('.symtab');ss=st.get_symbol_by_name('next_position') if st else None
            if not ss or not ss[0]['st_size']: continue
            s=ss[0];section=e.get_section(s['st_shndx']);raw=section.data()
            require(s['st_size']==len(raw)==588 and s['st_value']==0,'complete compiler STT_FUNC')
            rr=[]
            for rsec in e.iter_sections():
                if isinstance(rsec,RelocationSection) and rsec['sh_info']==s['st_shndx']:
                    syms=e.get_section(rsec['sh_link'])
                    for r in rsec.iter_relocations():
                        rs=syms.get_symbol(r['r_info_sym'])
                        rr.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':rs.name,'section':e.get_section(rs['st_shndx']).name if isinstance(rs['st_shndx'],int) else rs['st_shndx']})
            require([(r['offset'],r['type'],r['addend']) for r in rr]==[(561,2,-4),(567,9,-4),(576,2,-4),(582,9,-4)],'four real compiler relocations')
            require(masked(raw)==masked(body),'unlinked compiler comparison');objects.append(raw);object_relocs=rr
        require(len(objects)==1,'one post-LTO iterator object')
        builds.append({'linked_sha256':sha(compiled),'object_body_sha256':sha(objects[0]),'raw_equal':compiled==body,'bindings':sb})
        (d/'compiler.hex').write_text(objects[0].hex()+'\n', encoding="utf-8")
        run('rustc','+1.95.0','--edition=2021','-O','--crate-type=rlib','-Cembed-bitcode=yes',HERE/'construction.rs','--extern',f'positions={d}/libpositions.rlib','-o',d/'libconstruction.rlib')
        run('rustc','+1.95.0','--edition=2021','-O','--crate-type=lib','--emit=obj',HERE/'construction.rs','--extern',f'positions={d}/libpositions.rlib','-o',d/'construction.o')
        run('rustc','+1.95.0','--edition=2021','-O','-Clto=thin',HERE/'check.rs','-L',f'dependency={d}','--extern',f'construction={d}/libconstruction.rlib','--extern',f'positions={d}/libpositions.rlib','-o',d/'check')
        test_outputs.append(run(d/'check'))
    require(builds[0]==builds[1] and test_outputs[0]==test_outputs[1],'two independent builds')
    run('rustc','+1.95.0','--edition=2021','-O','--crate-type=lib','--emit=obj',SOURCE,'-o',WORK/'baseline.o')
    e=ELFFile(io.BytesIO((WORK/'baseline.o').read_bytes()));baseline=e.get_section_by_name('.symtab').get_symbol_by_name('next_position')[0]['st_size']
    require(baseline==604,'retain direct-build mismatch')
    mutation=bytearray(body);mutation[0x3b]^=1
    controls.append(reject('row-stride changed with digest bypassed',lambda:require(masked(mutation)==masked(body),'stride')))
    mutation2=bytearray(body);mutation2[0x6a]^=1
    controls.append(reject('initialization branch changed with digest bypassed',lambda:require(masked(mutation2)==masked(body),'branch')))
    original=target.rels[0x648f338];target.rels[0x648f338]=original+1
    controls.append(reject('relocated Location path shifted',lambda:require(semantic_bindings(bindings(target,START))==semantic_bindings(tb),'path')));target.rels[0x648f338]=original
    original=target.rels[0x64df830];target.rels[0x64df830]=original+1
    controls.append(reject('relocated unwrap callee shifted',lambda:bindings(target,START)));target.rels[0x64df830]=original
    wrong=bytearray(caller);wrong[0x4205500-0x4205370]^=1
    changed=next(i for i in rows(wrong,0x4205370) if i.address==0x42054ff)
    controls.append(reject('settlement caller redirected',lambda:require(changed.operands[0].imm==START,'caller')))
    target_relocs=[r['r_offset'] for s in target.elf.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations() if START<=r['r_offset']<END]
    require(not target_relocs,'no dynamic text relocations')
    result={'target_sha256':PIN,'source_sha256':sha(SOURCE.read_bytes()),'target_fde':fde,'caller_fde':cfde,'caller_site':hex(call.address),'target_length':588,'target_body_sha256':sha(body),'baseline_length':baseline,'thinlto_length':588,'raw_equal':False,'equal_unmasked_bytes':572,'masks':MASKS,'object_relocations':object_relocs,'target_dynamic_body_relocations':target_relocs,'target_bindings':tb,'builds':builds,'cfg':graph(body,START)[0],'negative_controls':controls,'owned_tests':test_outputs,'rustc':run('rustc','+1.95.0','-vV'),'capstone':capstone.__version__}
    out=json.dumps(result,indent=2)+'\n';(WORK/'comparison.json').write_text(out, encoding="utf-8")
    observations='\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in rows(body,START))+'\n'
    (WORK/'observations.tsv').write_text(observations, encoding="utf-8")
    for filename,actual in [('comparison.json',out),('observations.tsv',observations),('compiler.hex',(WORK/'a/compiler.hex').read_text(encoding="utf-8"))]:
        require((HERE/filename).read_text(encoding="utf-8")==actual,'retained '+filename)
    import construction_check
    construction_check.check(sys.modules[__name__],target)
    print(test_outputs[0]);print('PASS: 588-byte complete extent; 572 invariant bytes; four bound relocations; two builds; five corruption controls; direct baseline 604 bytes')
if __name__=='__main__': main()
