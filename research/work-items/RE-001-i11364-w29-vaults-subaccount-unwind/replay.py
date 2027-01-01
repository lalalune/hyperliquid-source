#!/usr/bin/env python3
"""MIT. Offline, packet-local rebuild and raw .eh_frame comparison; never execute ELF."""
import hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
import elftools
P = Path(__file__).resolve().parent
R = P.parents[2]
S = R / 'research/work-items/RE-007-node115-risk-exchange-vaults-logic-byte-matches'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [('vault_master_lookup_213',0x366af60,213),('vault_is_sub_account_134',0x366b040,134)]
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args, cwd=R, text=True).strip()
def dif(a,b): return [i for i in range(max(len(a),len(b))) if a[i:i+1] != b[i:i+1]]
def norm(b):
    b=bytearray(b); b[4:12]=b'\0'*8; return bytes(b)
def frames(elf):
    sec=elf.get_section_by_name('.eh_frame'); data=sec.data(); out=[]; cies={}; pos=0
    while pos<len(data):
        if pos+4>len(data): raise ValueError('truncated eh_frame record header')
        n=struct.unpack_from('<I',data,pos)[0]
        if n==0: break
        if n<4: raise ValueError('eh_frame record shorter than its CIE id')
        assert n!=0xffffffff and pos+n+4<=len(data)
        raw=data[pos:pos+n+4]; cid=struct.unpack_from('<I',raw,4)[0]
        if cid==0: cies[pos]=raw
        else: out.append((pos,raw,cies[pos+4-cid]))
        pos+=n+4
    return sec,out

def main():
    target=(R/'artifacts/node/115/hl-node').read_bytes(); assert sha(target)==DIGEST
    te=ELFFile(io.BytesIO(target)); ts,tf=frames(te)
    commands=[]
    with tempfile.TemporaryDirectory(prefix='.build-',dir=P) as td:
        td=Path(td)
        commands=[['rustc','+1.95.0','--edition=2021','--crate-type=rlib','-C','opt-level=3','-C','overflow-checks=yes','-C','embed-bitcode=no','-o',str(td/'libstubs.rlib'),str(S.relative_to(R)/'stubs.rs')],['rustc','+1.95.0','--edition=2021','--crate-type=bin','-C','opt-level=3','-C','overflow-checks=yes','-C','relocation-model=pie','-C','codegen-units=1','--extern','stubs='+str(td/'libstubs.rlib'),'--emit=obj','-o',str(td/'main.o'),str(S.relative_to(R)/'main.rs')]]
        for cmd in commands: subprocess.run(cmd,cwd=R,check=True,capture_output=True)
        obj=(td/'main.o').read_bytes()
        commands=[[x.replace(str(td),'$BUILD').replace(str(R)+'/', '') for x in cmd] for cmd in commands]
    oe=ELFFile(io.BytesIO(obj)); os,of=frames(oe); syms=oe.get_section_by_name('.symtab')
    er=oe.get_section_by_name('.rela.eh_frame'); rels={r['r_offset']:r for r in er.iter_relocations()}
    records=[]
    for token,va,size in CASES:
        found=[s for s in syms.iter_symbols() if token in s.name and s['st_info']['type']=='STT_FUNC']; assert len(found)==1
        sym=found[0]; idx=sym['st_shndx']; assert sym['st_value']==0 and sym['st_size']==size
        sec=oe.get_section(idx); body=sec.data(); assert len(body)==size
        text=te.get_section_by_name('.text'); off=text['sh_offset']+va-text['sh_addr']; tb=target[off:off+size]
        masks=[]; bodyrels=[]
        for rs in oe.iter_sections():
            if rs['sh_type']=='SHT_RELA' and rs['sh_info']==idx:
                for rel in rs.iter_relocations():
                    assert rel['r_info_type'] in (2,4,9,41,42)
                    at=rel['r_offset']; masks.extend(range(at,at+4))
                    bodyrels.append({'offset':at,'width':4,'type':rel['r_info_type'],'addend':rel['r_addend'],'symbol':syms.get_symbol(rel['r_info_sym']).name})
        assert not set(dif(body,tb))-set(masks)
        matches=[]
        for pos,raw,cie in of:
            rel=rels[pos+8]; rsym=syms.get_symbol(rel['r_info_sym'])
            if rsym['st_shndx']==idx:
                assert rel['r_info_type']==2 and rel['r_addend']+rsym['st_value']==0
                matches.append((pos,raw,cie))
        assert len(matches)==1
        op,ob,oc=matches[0]
        assert ob[8:12]==b'\0'*4
        ocp=op+4-struct.unpack_from('<I',ob,4)[0]
        found=[(p,b,c) for p,b,c in tf if ts['sh_addr']+p+8+struct.unpack_from('<i',b,8)[0]==va]; assert len(found)==1
        tp,tbframe,tc=found[0]
        tcp=tp+4-struct.unpack_from('<I',tbframe,4)[0]
        # zR CIE, pcrel sdata4 FDE addresses; no personality or LSDA encoding.
        assert tc[8:17]==bytes.fromhex('017a5200017810011b') and oc[8:17]==tc[8:17]
        assert tbframe[16]==ob[16]==0
        assert struct.unpack_from('<I',ob,12)[0]==struct.unpack_from('<I',tbframe,12)[0]==size
        assert oc==tc
        assert norm(ob)==norm(tbframe)
        mutant=bytearray(ob); mutant[-1]^=1
        assert norm(mutant)!=norm(tbframe)
        mutant=bytearray(ob); mutant[12]^=1
        assert norm(mutant)!=norm(tbframe)
        records.append({'component':'vaults','target_va':hex(va),'size':size,'symbol':sym.name,'target_body_file_offset':hex(off),'target_body_sha256':sha(tb),'compiled_body_sha256':sha(body),'body_raw_difference_offsets':dif(body,tb),'body_relocations':bodyrels,'body_normalized_equal':True,'target_fde_section_offset':hex(tp),'target_fde_file_offset':hex(ts['sh_offset']+tp),'target_fde_va':hex(ts['sh_addr']+tp),'target_cie_section_offset':hex(tcp),'target_cie_file_offset':hex(ts['sh_offset']+tcp),'target_cie_va':hex(ts['sh_addr']+tcp),'object_cie_section_offset':hex(ocp),'object_text_section':sec.name,'object_initial_pc_relocation':{'type':2,'section_offset':op+8,'addend':0},'object_fde_section_offset':hex(op),'object_fde_file_offset':hex(os['sh_offset']+op),'target_fde_hex':tbframe.hex(),'object_fde_hex':ob.hex(),'fde_raw_difference_offsets':dif(tbframe,ob),'fde_normalized_equal':norm(tbframe)==norm(ob),'cie_raw_equal':tc==oc,'target_cie_hex':tc.hex(),'object_cie_hex':oc.hex(),'cfi_program_including_padding_equal':tbframe[17:]==ob[17:],'lsda':None,'personality':None,'negative_controls':['CFI byte flip rejected','range byte flip rejected']})
    result={'target_sha256':DIGEST,'source_files':{str(p.relative_to(R)):sha(p.read_bytes()) for p in (S/'main.rs',S/'stubs.rs')},'tools':{'rustc':run(['rustc','+1.95.0','-vV']),'python':run(['python3','--version']),'pyelftools':elftools.__version__,'readelf':run(['readelf','--version']).splitlines()[0]},'compile_commands':commands,'fde_normalization':'Zero only bytes [4,8) CIE back-reference and [8,12) relocated initial PC. Retain length, range, augmentation, instructions and padding. CIE compared raw.','records':records}
    path=P/'measurements.json'
    if '--write' in __import__('sys').argv: path.write_text(json.dumps(result,indent=2)+'\n')
    else: assert json.loads(path.read_text())==result, 'committed measurements differ'
    print(json.dumps({'records':len(records),'fde_raw_equal':sum(not r['fde_raw_difference_offsets'] for r in records),'fde_normalized_equal':sum(r['fde_normalized_equal'] for r in records),'cie_raw_equal':sum(r['cie_raw_equal'] for r in records),'negative_controls':4}))
if __name__=='__main__': main()
