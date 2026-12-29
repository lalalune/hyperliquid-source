#!/usr/bin/env python3
"""MIT. Offline source builds and static ELF reads; never execute captured code."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import CallFrameInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'work/w36/epoch-dual-edge'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS = ['--edition=2024', '--crate-type=rlib', '--crate-name=p', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=4', '-Crelocation-model=pie',
         '-Cllvm-args=--inline-threshold=75']
RANGES = {'caller':(0x36c8430,838), 'search':(0x4551810,283), 'iterator':(0x37c5530,553)}
sha = lambda b: hashlib.sha256(b).hexdigest()

class Image:
    def __init__(self, path):
        self.raw=path.read_bytes()
        assert sha(self.raw)==DIGEST
        self.elf=ELFFile(io.BytesIO(self.raw))
        self.rela={r['r_offset']:(r['r_info_type'],r['r_addend'])
                   for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()}
    def read(self,a,n):
        for s in self.elf.iter_sections():
            if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                at=s['sh_offset']+a-s['sh_addr'];return self.raw[at:at+n]
        raise ValueError(hex(a))
    def relative(self,a):
        kind,dest=self.rela[a];assert kind==8;return dest
    def fdes(self):
        hdr=self.elf.get_section_by_name('.eh_frame_hdr');b=hdr.data();base=hdr['sh_addr']
        assert b[:4]==bytes.fromhex('011b033b')
        count=struct.unpack_from('<I',b,8)[0];assert len(b)==12+8*count
        eh=self.elf.get_section_by_name('.eh_frame')
        c=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],self.elf.get_dwarf_info().structs,for_eh_frame=True)
        selected={a:n for a,n in RANGES.values()};result={}
        for off,frame in struct.iter_unpack('<ii',b[12:]):
            a=base+off
            if a in selected:
                ent=c._parse_entry_at(base+frame-eh['sh_addr'])
                assert ent.header.initial_location==a and ent.header.address_range==selected[a]
                result[a]={'start':hex(a),'end':hex(a+selected[a]),'fde_va':hex(base+frame),
                           'cie_augmentation':ent.cie.header.augmentation.decode()}
        assert set(result)==set(selected)
        return result

class Objects:
    def __init__(self,folder):
        self.symbols={}
        for path in sorted(folder.glob('*.o')):
            e=ELFFile(io.BytesIO(path.read_bytes()));tab=e.get_section_by_name('.symtab')
            if tab is None:continue
            for symbol in tab.iter_symbols():
                sec=symbol['st_shndx'];start=symbol['st_value'];size=symbol['st_size']
                if not isinstance(sec,int) or not size:continue
                data=e.get_section(sec).data()[start:start+size];rs=[]
                for rsec in e.iter_sections():
                    if isinstance(rsec,RelocationSection) and rsec['sh_info']==sec:
                        rt=e.get_section(rsec['sh_link'])
                        for r in rsec.iter_relocations():
                            off=r['r_offset']-start
                            if 0<=off<size:
                                target=rt.get_symbol(r['r_info_sym']);name=target.name
                                if not name:
                                    assert target['st_info']['type']=='STT_SECTION' and target['st_value']==0
                                    aliases=[v for v in rt.iter_symbols() if v.name and v['st_shndx']==target['st_shndx'] and v['st_value']==0 and v['st_size']]
                                    assert len(aliases)==1
                                    name=aliases[0].name
                                rs.append([off,r['r_info_type'],r['r_addend'],name])
                assert symbol.name not in self.symbols,(symbol.name,path)
                self.symbols[symbol.name]=(data,sorted(rs))
    def find(self,part):
        hits=[n for n in self.symbols if part in n];assert len(hits)==1,(part,hits)
        return hits[0]


def build(text,folder,flags=FLAGS):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'probe.rs').write_text(text, encoding="utf-8")
    subprocess.run(['rustc',*flags,'probe.rs','-o','libp.rlib'],cwd=folder,check=True)
    subprocess.run(['ar','x','libp.rlib'],cwd=folder,check=True)
    return Objects(folder)


def cfg(body,start):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    instructions=list(md.disasm(body,start));assert sum(i.size for i in instructions)==len(body)
    starts={i.address for i in instructions};edges=[]
    for i in instructions:
        if i.mnemonic.startswith('j'):
            dest=int(i.op_str,16);assert dest in starts;edges.append([hex(i.address),hex(dest)])
    return instructions,edges


def rejected(fn):
    try:fn()
    except (AssertionError,ValueError,KeyError):return True
    return False


def check_body(code,rs,target,start,plan):
    assert len(code)==len(target)
    assert len(rs)==len(plan)
    masked=set()
    for (at,kind,add,name),(want,typ,symbol,dest) in zip(rs,plan):
        assert (at,kind,add)==(want,typ,-4) and name==symbol
        prefix={4:b'\xe8',9:b'\xff\x15',2:b'\x48\x8d\x3d'}[kind]
        assert code[at-len(prefix):at]==target[at-len(prefix):at]==prefix
        assert start+at+4+struct.unpack_from('<i',target,at)[0]==dest
        masked.update(range(at,at+4))
    assert all(code[i]==target[i] for i in range(len(code)) if i not in masked)
    return masked


def check_location(raw,filename,want):
    assert len(raw)==24 and raw[:8]==bytes(8)
    n,line,col=struct.unpack_from('<QII',raw,8)
    assert (n,line,col)==(want['length'],want['line'],want['column'])
    assert filename[:n].hex()==want['filename_hex']


def compare(o,node):
    search=o.find('binary_search_by17');iterator=o.find('Iterator$GT$4next17');drop=o.find('10drop_error17')
    symbols={'caller':'is_active_validator','search':search,'iterator':iterator}
    rs=o.symbols[iterator][1]
    assert len(rs)==4
    assert rs[1][3].endswith('6option13unwrap_failed') and rs[3][3]==rs[1][3]
    plans={'caller':[(190,4,search,0x4551810),(580,4,iterator,0x37c5530),(679,4,drop,0x36dae30)],
           'search':[], 'iterator':[(526,2,rs[0][3],0x646ebd8),(532,9,rs[1][3],0x64df830),
                                     (541,2,rs[2][3],0x646aa60),(547,9,rs[3][3],0x64df830)]}
    records=[];controls={'nonrelocation_bytes':0,'redirected_operands':0,'wrong_addends':0,'wrong_symbols':0,'locations':0}
    for label,(start,size) in RANGES.items():
        code,relocs=o.symbols[symbols[label]];target=node.read(start,size)
        mask=check_body(code,relocs,target,start,plans[label]);instructions,branches=cfg(target,start)
        if label=='search':assert all(i.mnemonic!='call' and 'rip' not in i.op_str for i in instructions)
        for i in range(size):
            if i in mask:continue
            bad=bytearray(code);bad[i]^=1
            assert rejected(lambda:check_body(bad,relocs,target,start,plans[label]));controls['nonrelocation_bytes']+=1
        for i,r in enumerate(relocs):
            bad=bytearray(target);bad[r[0]]^=1
            assert rejected(lambda:check_body(code,relocs,bad,start,plans[label]));controls['redirected_operands']+=1
            bad=copy.deepcopy(relocs);bad[i][2]=0
            assert rejected(lambda:check_body(code,bad,target,start,plans[label]));controls['wrong_addends']+=1
            bad=copy.deepcopy(relocs);bad[i][3]='opaque_wrong_wrapper'
            assert rejected(lambda:check_body(code,bad,target,start,plans[label]));controls['wrong_symbols']+=1
        records.append(dict(name=label,symbol=symbols[label],start=hex(start),end=hex(start+size),length=size,
                            target_sha256=sha(target),compiled_sha256=sha(code),compiled_hex=code.hex(),
                            raw_equal_bytes=sum(a==b for a,b in zip(code,target)),nonrelocation_equal_bytes=size-len(mask),
                            masked_offsets=sorted(mask),relocations=relocs,branches=branches,instructions=len(instructions)))
    locations=[]
    for at,kind,symbol,dest in plans['iterator']:
        if kind!=2:continue
        target=node.read(dest,24);n,line,col=struct.unpack_from('<QII',target,8);ptr=node.relative(dest)
        want=dict(address=hex(dest),length=n,line=line,column=col,pointer=hex(ptr),filename_hex=node.read(ptr,n).hex())
        raw,rels=o.symbols[symbol];assert len(rels)==1 and rels[0][:3]==[0,1,0]
        filename,none=o.symbols[rels[0][3]];assert not none
        check_location(raw,filename,want)
        for i in [0,8,16,20]:
            bad=bytearray(raw);bad[i]^=1;assert rejected(lambda:check_location(bad,filename,want));controls['locations']+=1
        bad=bytearray(filename);bad[0]^=1;assert rejected(lambda:check_location(raw,bad,want));controls['locations']+=1
        locations.append(dict(target=want,compiled_hex=raw.hex(),filename_hex=filename.hex(),relocations=rels))
    assert node.relative(0x64df830)==0x1680c10
    # The retained exported pointer may name a wrapper, but neither caller edge does.
    wrapper=o.find('6search17');abi,abirs=o.symbols['SEARCH_ABI'];assert abi==bytes(8) and abirs==[[0,1,0,wrapper]]
    wc,wr=o.symbols[wrapper];assert wc==bytes.fromhex('e900000000') and wr==[[1,4,-4,search]]
    dc,dr=o.symbols[drop];assert len(dc)==11 and not dr
    return dict(target_sha256=DIGEST,windows=records,locations=locations,controls=controls,
                unused_abi_wrapper={'compiled_hex':wc.hex(),'relocations':wr,'static_relocations':abirs},
                error_drop={'target':'0x36dae30','target_extent':842,'compiled_hex':dc.hex(),'compiled_extent':len(dc),'status':'opaque placeholder; unresolved'},
                panic_slot={'address':'0x64df830','target':'0x1680c10','status':'implementation unresolved'})


def tests(text,folder,expect):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'probe.rs').write_text(text+'\n'+(HERE/'checks.rs').read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(['rustc','--edition=2024','--test','-Copt-level=3','-Coverflow-checks=yes','probe.rs','-o','checks'],cwd=folder,check=True)
    r=subprocess.run([str(folder/'checks'),'--nocapture'],capture_output=True,text=True)
    (folder/'output.log').write_text(r.stdout+r.stderr, encoding="utf-8")
    assert (r.returncode==0) if expect else (r.returncode==101),r.stdout+r.stderr
    print(r.stdout if expect else 'compiled source mutation rejected: '+folder.name,flush=True)


def main():
    for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,name=line.split('  ',1)
        assert sha((ROOT/name).read_bytes())==digest, name
    os.environ['RUSTUP_TOOLCHAIN']='1.95.0'
    version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
    OUT.mkdir(parents=True,exist_ok=True)
    node=Image(ROOT/'artifacts/node/115/hl-node');fdes=node.fdes();text=(HERE/'probe.rs').read_text(encoding="utf-8")
    a=build(text,OUT/'first');result=compare(a,node)
    b=build(text,OUT/'second');assert result==compare(b,node)
    tests(text,OUT/'tests',True)
    tests(text.replace('candidate.cmp(key)','candidate.cmp(key).reverse()'),OUT/'reverse-search',False)
    tests(text.replace('Self::Large(rows) => rows.next()','Self::Large(rows) => rows.next_back()'),OUT/'reverse-tree',False)
    # Prior 2-CGU result cannot silently be credited with this same-build closure.
    old=build(text,OUT/'two-cgu',[f.replace('codegen-units=4','codegen-units=2') for f in FLAGS])
    assert rejected(lambda:compare(old,node))
    result['rejected_two_cgu']={k:len(old.symbols[old.find(v)][0]) for k,v in [('caller','is_active_validator'),('search','binary_search_by17'),('iterator','Iterator$GT$4next17')]}
    result['fdes']=list(fdes.values());result['flags']=FLAGS;result['tools']={'rustc':version,'capstone':capstone.__version__}
    result['input_sha256']={f:sha((HERE/f).read_bytes()) for f in ['probe.rs','checks.rs','focused-records.json']}
    result['two_builds_equal']=True
    output=json.dumps(result,indent=2)+'\n';(OUT/'results.json').write_text(output, encoding="utf-8")
    raw=[]
    for label,(start,size) in RANGES.items():
        for i in cfg(node.read(start,size),start)[0]:
            if i.mnemonic=='call' or 'rip' in i.op_str:raw.append(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
    (OUT/'original.tsv').write_text('\n'.join(raw)+'\n', encoding="utf-8")
    assert json.loads((HERE/'results.json').read_text(encoding="utf-8"))==result
    assert (HERE/'original.tsv').read_bytes()==(OUT/'original.tsv').read_bytes()
    print('PASS: same build direct caller/search/iterator; 1646/1646 nonrelocation bytes; all 7 relocation fields checked.')
    print('No complete path identity: diagnostic placeholder and panic implementation remain unresolved.')

if __name__=='__main__':main()
