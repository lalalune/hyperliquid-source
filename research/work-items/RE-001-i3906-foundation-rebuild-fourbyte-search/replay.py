#!/usr/bin/env python3
"""MIT. No target execution: compare fresh Rust object functions to #115."""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = {0x57f6b50: 373, 0x57fba40: 378}
def digest(data): return hashlib.sha256(data).hexdigest()
def verify_manifest():
    for line in (P/'MANIFEST.sha256').read_text().splitlines():
        h, name = line.split('  ', 1)
        if Path(name).name != name:
            raise ValueError('manifest entry outside packet: ' + name)
        assert digest((P/name).read_bytes()) == h, name

def exact(code, target):
    return len(code) == len(target) and code == target

def collect():
    assert 'release: 1.95.0\n' in subprocess.check_output(['rustc','-Vv'],text=True)
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(raw) == SHA
    elf = ELFFile(io.BytesIO(raw))
    def read(a, n):
        seg, = [s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']]
        off = a - seg['p_vaddr'] + seg['p_offset']
        return raw[off:off+n], off
    sec = elf.get_section_by_name('.eh_frame')
    data = sec.data()
    frames = {}
    pos = 0
    while pos < len(data):
        size, = struct.unpack_from('<I',data,pos)
        if size == 0: break
        assert size != 0xffffffff and pos+size+4 <= len(data)
        cie, = struct.unpack_from('<I',data,pos+4)
        if cie:
            rel, n = struct.unpack_from('<iI',data,pos+8)
            frames[sec['sh_addr']+pos+8+rel] = (n,pos,size+4)
        pos += size+4
    # Validate the compact index's encoding and selected extents with pyelftools.
    cfi = CallFrameInfo(io.BytesIO(data),len(data),sec['sh_addr'],elf.get_dwarf_info().structs,for_eh_frame=True)
    cs = Cs(CS_ARCH_X86,CS_MODE_64); cs.detail = True
    rows = []
    for a,n in TARGETS.items():
        size,off,total = frames[a]
        fde = cfi._parse_entry_at(off)
        assert fde['initial_location']==a and fde['address_range']==n==size
        assert fde.cie.augmentation_dict['FDE_encoding']==0x1b
        target,fileoff = read(a,n)
        ins = list(cs.disasm(target,a))
        assert sum(i.size for i in ins)==n
        starts = {i.address for i in ins}
        branches=[]
        assert not any(i.group(CS_GRP_CALL) for i in ins)
        for i in ins:
            if i.group(CS_GRP_JUMP):
                assert i.operands[0].type==2 and i.operands[0].imm in starts
                branches.append([i.address-a,i.mnemonic,i.operands[0].imm-a])
        assert a+1 not in frames
        rows.append(dict(start=hex(a),end=hex(a+n),file_offset=fileoff,body_hex=target.hex(),body_sha256=digest(target),fde_hex=data[off:off+total].hex(),cie_hex=data[fde.cie.offset:fde.cie.offset+fde.cie['length']+4].hex(),instructions=len(ins),branches=branches,callers=[]))
    # Enumerate E8 candidates and validate each site in its complete caller FDE.
    text = elf.get_section_by_name('.text'); tb=text.data(); base=text['sh_addr']
    ordered=sorted(frames); off=-1
    by_start={int(r['start'],16):r for r in rows}
    while True:
        off=tb.find(b'\xe8',off+1)
        if off<0 or off+5>len(tb): break
        dest=base+off+5+struct.unpack_from('<i',tb,off+1)[0]
        if dest not in TARGETS: continue
        site=base+off; entry=ordered[bisect.bisect_right(ordered,site)-1]
        n,fp,_=frames[entry]
        if site>=entry+n: continue
        body,_=read(entry,n)
        instructions=list(cs.disasm(body,entry))
        assert sum(i.size for i in instructions)==n
        if not any(i.address==site and i.mnemonic=='call' and i.operands[0].imm==dest for i in instructions): continue
        fde=cfi._parse_entry_at(fp)
        assert fde['initial_location']==entry and fde['address_range']==n
        by_start[dest]['callers'].append(dict(site=hex(site),entry=hex(entry),end=hex(entry+n),caller_sha256=digest(body),call_hex=tb[off:off+5].hex()))
    assert all(r['callers'] for r in rows)
    focused=json.loads((P/'focused-inputs.json').read_text())
    for edge in focused['prior_query_edges']:
        assert any(c['site']==edge['site'] and c['call_hex']==edge['bytes'] for c in by_start[int(edge['direct_target'],16)]['callers'])
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fourbyte-search-',dir=Path('work').resolve()) as td:
        tmp=Path(td)
        def compile_objects(cgu, name):
            out=tmp/name;out.mkdir()
            subprocess.run(['rustc','--edition=2024','--crate-type=lib','--crate-name=fourbyte_search','--emit=obj','-Copt-level=3','-Coverflow-checks=yes',f'-Ccodegen-units={cgu}','--out-dir',str(out),str(P/'probe.rs')],check=True)
            functions=[]; wrappers=[]
            for p in sorted(out.glob('*.o')):
                obj=ELFFile(io.BytesIO(p.read_bytes()))
                for sym in obj.get_section_by_name('.symtab').iter_symbols():
                    if not sym['st_size'] or sym['st_info']['type']!='STT_FUNC': continue
                    section=obj.get_section(sym['st_shndx']); code=section.data()
                    assert sym['st_value']==0 and len(code)==sym['st_size']
                    relocs=[]
                    for rs in obj.iter_sections():
                        if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
                            st=obj.get_section(rs['sh_link'])
                            relocs.extend([r['r_offset'],r['r_info_type'],r['r_addend'],st.get_symbol(r['r_info_sym']).name] for r in rs.iter_relocations())
                    if 'binary_search_by' in sym.name:
                        assert not relocs
                        functions.append((sym.name,code))
                    elif 'search16' in sym.name or 'search40' in sym.name:
                        wrappers.append(dict(name=sym.name,hex=code.hex(),relocations=relocs))
            return functions, wrappers
        builds=[]
        for repeat in ['a','b']:
            funcs,wrappers=compile_objects(16,repeat)
            assert len(funcs)==2 and len(wrappers)==2
            mapping={len(code):(name,code) for name,code in funcs}
            result=[]
            for a,n in TARGETS.items():
                name,code=mapping[n]; target,_=read(a,n)
                assert exact(code,target)
                assert any(w['hex']=='e900000000' and w['relocations']==[[1,4,-4,name]] for w in wrappers)
                for i in range(n):
                    changed=bytearray(target);changed[i]^=1
                    assert not exact(code,changed)
                assert not exact(code,target[:-1]) and not exact(code,target+b'\0')
                assert not exact(code,read(a+1,n)[0])
                result.append(dict(symbol=name,bytes=n,source_sha256=digest(code),raw_equal=n,relocations=[],byte_controls=n,extent_controls=2,interior_controls=1))
            builds.append(dict(functions=result,wrappers=wrappers))
        assert builds[0]==builds[1]
        # Preserve the actual failed compilation context without clipping either body.
        funcs,wrappers=compile_objects(1,'one-cgu-negative')
        assert not funcs
        negative=[]
        for w in wrappers:
            code=bytes.fromhex(w['hex']); a=0x57f6b50 if 'search40' in w['name'] else 0x57fba40
            target,_=read(a,TARGETS[a]); assert not exact(code,target)
            negative.append(dict(name=w['name'],target=hex(a),target_length=len(target),source_length=len(code),source_sha256=digest(code),comparison='extent-mismatch'))
        # Only newly authored test executables run. Never execute artifacts/.
        test_results=[]
        source=(P/'probe.rs').read_text()
        variants=[('positive',source),('reversed',source.replace('r.0.cmp(needle)','needle.cmp(&r.0)')),('first-byte-only',source.replace('r.0.cmp(needle)','r.0.0[0].cmp(&needle.0[0])'))]
        for name,src in variants:
            path=tmp/(name+'.rs');path.write_text(src);exe=tmp/(name+'-tests')
            subprocess.run(['rustc','--edition=2024','--crate-name=search_tests','--test','-Copt-level=3','-Coverflow-checks=yes',str(path),'-o',str(exe)],check=True)
            proc=subprocess.run([str(exe),'--nocapture'],capture_output=True,text=True)
            assert (proc.returncode==0)==(name=='positive'),proc.stdout+proc.stderr
            if name=='positive':
                ranks=sorted(line for line in proc.stdout.splitlines() if line.startswith('rank cases='))
                assert len(ranks)==2
                print('\n'.join(ranks))
            test_results.append(dict(variant=name,exit_code=proc.returncode))
    return dict(target_sha256=SHA,rows=rows,build=builds[0],fresh_builds=2,negative_context=negative,tests=test_results,rank_results=ranks)

def main():
    verify_manifest()
    result=collect()
    assert result==json.loads((P/'observations.json').read_text())
    print(json.dumps(dict(status='pass',functions=2,raw_equal=751,bytes=751,byte_controls=751,extent_controls=4,interior_controls=2,fresh_builds=2,compiled_mutants_rejected=2)))
if __name__=='__main__': main()
