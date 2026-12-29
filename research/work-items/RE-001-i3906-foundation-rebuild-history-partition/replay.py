#!/usr/bin/env python3
"""MIT. Offline full-function compiler comparison; never executes captured ELF."""
import bisect, hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
FLAGS=['+1.95.0','--edition=2024','--crate-type=lib','--crate-name=history_partition','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=16','--emit=obj']
def compile_probe(source,out):
    out.mkdir()
    subprocess.run(['rustc',*FLAGS,'--out-dir',str(out),str(source)],check=True,capture_output=True)
    found=[]
    for path in out.glob('*.o'):
        e=ELFFile(io.BytesIO(path.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if 'VecDeque' not in s.name or 'partition_point' not in s.name or not s['st_size']:continue
            section=e.get_section(s['st_shndx']);body=section.data()
            assert s['st_info']['type']=='STT_FUNC' and s['st_value']==0 and s['st_size']==len(body)
            relocs=[r for r in e.iter_sections() if r['sh_type'] in ('SHT_RELA','SHT_REL') and r['sh_info']==s['st_shndx'] and r.num_relocations()]
            assert not relocs
            found.append(body)
    assert len(found)==2
    return sorted(found)
def main():
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        h,n=line.split('  ',1);assert sha((P/n).read_bytes())==h,n
    focused=json.loads((P/'focused-inputs.json').read_text(encoding="utf-8"));assert focused['target_sha256']==SHA
    raw=Path('artifacts/node/115/hl-node').read_bytes();assert sha(raw)==SHA
    elf=ELFFile(io.BytesIO(raw))
    def read(a,n):
        seg,=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']]
        off=a-seg['p_vaddr']+seg['p_offset'];return raw[off:off+n],off
    # Target-specific DW_EH_PE_pcrel|sdata4 FDE encoding, checked against its CIE.
    sec=elf.get_section_by_name('.eh_frame');d=sec.data();pos=0;fdes={};cies={}
    while pos<len(d):
        size=struct.unpack_from('<I',d,pos)[0]
        if not size:break
        assert size!=0xffffffff
        cie=struct.unpack_from('<I',d,pos+4)[0]
        if not cie:cies[pos]=d[pos:pos+size+4].hex()
        else:
            pc,n=struct.unpack_from('<iI',d,pos+8);a=sec['sh_addr']+pos+8+pc
            fdes[a]=(n,d[pos:pos+size+4].hex(),pos+4-cie)
        pos+=size+4
    addresses=[0x57f2b50,0x57f35c0];cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    rows=[]
    for a in addresses:
        n,fde,cie=fdes[a];assert n==234
        assert cies[cie]=='1400000000000000017a5200017810011b0c070890010000'
        body,off=read(a,n);prior=focused['fdes'][hex(a)]
        assert (n,off,sha(body))==(prior['size'],prior['file_offset'],prior['sha256'])
        ins=list(cs.disasm(body,a));assert sum(i.size for i in ins)==n
        starts={i.address for i in ins};branches=[]
        for i in ins:
            assert not i.group(CS_GRP_CALL)
            assert not any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands)
            if i.group(CS_GRP_JUMP):
                assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in starts
                branches.append([i.address-a,i.mnemonic,i.operands[0].imm-a])
        rows.append(dict(start=hex(a),end=hex(a+n),file_offset=off,sha256=sha(body),target_hex=body.hex(),fde_hex=fde,cie_hex=cies[cie],branches=branches,callers=[]))
    # Scan direct calls and validate each site against decoded complete caller FDE.
    text=elf.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];ordered=sorted(fdes);pos=0
    while True:
        pos=tb.find(b'\xe8',pos)
        if pos<0 or pos+5>len(tb):break
        site=base+pos;dest=site+5+struct.unpack_from('<i',tb,pos+1)[0]
        if dest in addresses:
            caller=ordered[bisect.bisect_right(ordered,site)-1];n=fdes[caller][0]
            if caller<=site<caller+n:
                code,_=read(caller,n)
                if any(i.address==site and i.mnemonic=='call' for i in cs.disasm(code,caller)):
                    rows[addresses.index(dest)]['callers'].append(dict(site=hex(site),entry=hex(caller),end=hex(caller+n),call_hex=tb[pos:pos+5].hex(),caller_sha256=sha(code)))
        pos+=1
    assert all(r['callers'] for r in rows)
    targets=sorted(bytes.fromhex(r['target_hex']) for r in rows)
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='history-partition-',dir=Path('work').resolve()) as tmp:
        tmp=Path(tmp)
        first=compile_probe(P/'probe.rs',tmp/'a');second=compile_probe(P/'probe.rs',tmp/'b')
        assert first==second==targets
        for body in targets:
            for i in range(len(body)):
                bad=bytearray(body);bad[i]^=1;assert bytes(bad) not in first
            assert body[:-1] not in first and body+b'\0' not in first
        source=(P/'probe.rs').read_text(encoding="utf-8")
        exe=tmp/'boundary-tests'
        testflags=['rustc','+1.95.0','--edition=2024','--test','-Copt-level=3','-Coverflow-checks=yes']
        subprocess.run([*testflags,str(P/'probe.rs'),'-o',str(exe)],check=True,capture_output=True)
        test=subprocess.run([str(exe),'--nocapture'],check=True,capture_output=True,text=True)
        count=int(test.stdout.split('boundary_queries=')[1].splitlines()[0]);assert count>100000
        negatives=[]
        for name,replacement in [('strict','row.key<*key'),('signed','(row.key as i64)<=(*key as i64)')]:
            mutant=tmp/(name+'.rs');assert source.count('row.key<=*key')==2
            mutant.write_text(source.replace('row.key<=*key',replacement), encoding="utf-8")
            bodies=compile_probe(mutant,tmp/name);assert not any(b in targets for b in bodies)
            badexe=tmp/(name+'-tests');subprocess.run([*testflags,str(mutant),'-o',str(badexe)],check=True,capture_output=True)
            bad=subprocess.run([str(badexe),'--nocapture'],capture_output=True,text=True)
            assert bad.returncode!=0 and 'assertion' in bad.stdout+bad.stderr
            negatives.append(dict(mutation=name,body_sha256=[sha(b) for b in bodies],test_exit=bad.returncode))
    result=dict(target_sha256=SHA,rows=rows,compiler_sha256=[sha(b) for b in first],raw_equal_bytes=468,denominator_bytes=468,relocations=[],masks=[],boundary_queries=count,byte_corruption_controls=468,extent_controls=4,negative_compilations=negatives)
    assert result==json.loads((P/'observations.json').read_text(encoding="utf-8"))
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
