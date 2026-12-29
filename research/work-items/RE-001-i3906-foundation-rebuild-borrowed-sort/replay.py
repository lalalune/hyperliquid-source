#!/usr/bin/env python3
"""MIT. Static compiler relocation closure; executes only authored Rust tests."""
import bisect, hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
P=Path(__file__).resolve().parent
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run():
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        h,n=line.split('  ',1);assert sha((P/n).read_bytes())==h,n
    raw=Path('artifacts/node/115/hl-node').read_bytes();assert sha(raw)==SHA
    e=ELFFile(io.BytesIO(raw))
    def read(a,n):
        seg,=[s for s in e.iter_segments() if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']]
        o=a-seg['p_vaddr']+seg['p_offset'];return raw[o:o+n],o
    # This target's .eh_frame records use pcrel sdata4 entry and udata4 range.
    sec=e.get_section_by_name('.eh_frame');data=sec.data();extents={};pos=0
    while pos<len(data):
        size=struct.unpack_from('<I',data,pos)[0]
        if not size:break
        assert size!=0xffffffff
        cie=struct.unpack_from('<I',data,pos+4)[0]
        if cie:
            pc,n=struct.unpack_from('<iI',data,pos+8)
            start=sec['sh_addr']+pos+8+pc
            extents[start]=(n,data[pos:pos+size+4].hex())
        pos+=size+4
    bindings=[]
    for r in e.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_offset']==0x64dfb50:
            sym=e.get_section(e.get_section_by_name('.rela.dyn')['sh_link']).get_symbol(r['r_info_sym'])
            bindings.append((r['r_info_type'],sym.name,r['r_addend']))
    assert bindings==[(6,'memcmp',0)]
    # Find direct rel32 callers, then require instruction boundaries in full caller FDEs.
    text=e.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];ordered=sorted(extents)
    xrefs={a:[] for a in (0x26c7790,0x53ec940)}
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    for off in range(len(tb)-4):
        if tb[off]!=0xe8:continue
        dest=base+off+5+struct.unpack_from('<i',tb,off+1)[0]
        if dest not in xrefs:continue
        site=base+off;entry=ordered[bisect.bisect_right(ordered,site)-1];n,_=extents[entry]
        if site>=entry+n:continue
        body,_=read(entry,n)
        if any(i.address==site and i.mnemonic=='call' for i in cs.disasm(body,entry)):
            xrefs[dest].append(dict(site=hex(site),caller=hex(entry),caller_end=hex(entry+n)))
    assert all(xrefs.values())
    baseline=json.loads((P/'focused-inputs.json').read_text(encoding="utf-8"))
    results=[]
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='borrowed-sort-',dir=Path('work').resolve()) as tmp:
        tmp=Path(tmp)
        for repeat in ('a','b'):
            out=tmp/repeat;out.mkdir()
            subprocess.run(['rustc','+1.95.0','--edition=2024','--crate-type=lib','--crate-name=borrowed_sort','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=16','--emit=obj','--out-dir',str(out),str(P/'probe.rs')],check=True)
            candidates=[]
            for path in out.glob('*.o'):
                obj=ELFFile(io.BytesIO(path.read_bytes()));syms=obj.get_section_by_name('.symtab')
                for s in syms.iter_symbols():
                    if 'insertion_sort_shift_left' not in s.name or not s['st_size']:continue
                    idx=s['st_shndx'];section=obj.get_section(idx);code=section.data()
                    assert s['st_value']==0 and s['st_size']==len(code)
                    rel=[]
                    for rs in obj.iter_sections():
                        if rs['sh_type']=='SHT_RELA' and rs['sh_info']==idx:
                            st=obj.get_section(rs['sh_link'])
                            rel.extend((r['r_offset'],r['r_info_type'],r['r_addend'],st.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations())
                    candidates.append((code,rel))
            (code,rel),=candidates
            assert rel==[(74,9,-4,'memcmp')],rel
            assert sha(code)==baseline['source_body_sha256']
            rows=[]
            for a in (0x26c7790,0x53ec940):
                n,fde=extents[a];assert n==len(code)==223
                target,offset=read(a,n)
                linked=bytearray(code);struct.pack_into('<i',linked,74,0x64dfb50-4-(a+74))
                assert linked==target
                cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
                ins=list(cs.disasm(target,a));assert sum(i.size for i in ins)==n
                starts={i.address for i in ins};branches=[]
                for i in ins:
                    if i.group(CS_GRP_JUMP):
                        assert i.operands[0].type==2 and i.operands[0].imm in starts
                        branches.append([i.address-a,i.mnemonic,i.operands[0].imm-a])
                assert [(i.address-a,i.op_str) for i in ins if i.mnemonic=='call']==[(145,'rbp'),(206,'rbp')]
                for j in range(n):
                    bad=bytearray(target);bad[j]^=1;assert bad!=linked
                    assert all(bad[k]==code[k] for k in range(n) if k not in range(74,78)) == (j in range(74,78))
                assert linked!=target[:-1] and linked!=target+b'\0' and a+1 not in extents
                wrong=bytearray(code);struct.pack_into('<i',wrong,74,0x64dfb58-4-(a+74));assert wrong!=target
                rows.append(dict(start=hex(a),end=hex(a+n),file_offset=offset,direct_callers=xrefs[a],target_hex=target.hex(),fde_hex=fde,branches=branches,raw_equal=sum(x==y for x,y in zip(code,target)),placed_equal=n,byte_mutations_rejected=n,extent_controls=2,wrong_slot_controls=1))
            results.append(dict(target_sha256=SHA,source_hex=code.hex(),relocations=rel,import_binding=bindings,rows=rows))
        assert results[0]==results[1]
        exe=tmp/'tests'
        subprocess.run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level=3','-Coverflow-checks=yes',str(P/'probe.rs'),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    result=json.loads(json.dumps(results[0]))
    assert result==json.loads((P/'observations.json').read_text(encoding="utf-8"))
    print(json.dumps({'status':'pass','target':SHA,'functions':2,'bytes':446,'mutations':446,'fresh_builds':2}))
if __name__=='__main__':run()
