#!/usr/bin/env python3
"""Static #115 verification; builds/runs authored tests only. No arguments."""
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
if not __debug__ or len(sys.argv) != 1:
    raise RuntimeError('Use without arguments or Python -O')
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
WORK=ROOT/'work/round8-44/replay'
WORK.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);CS.detail=True
START,END=0x3d5e960,0x3d5eb99
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHIM=ROOT/'research/work-items/RE-009-i3910-storage-key-builders-wave1/jem_shim.rs'

def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,env=None,good=True):
    p=subprocess.run([str(a) for a in args],cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print(p.stdout,end='')
    if good:assert p.returncode==0,(args,p.returncode)
    else:assert p.returncode!=0,('mutation escaped',args)
    return p.stdout

def at(elf,va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(hex(va))

def decode(body,base):
    ins=list(CS.disasm(body,base));assert sum(i.size for i in ins)==len(body)
    return ins

def asm(body,base):
    return ''.join(f'{i.address:#x}  {i.bytes.hex()}  {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in decode(body,base))

# These are instruction-level semantic guards, independent of image/body hashes.
def facts(body):
    d={i.address:i for i in decode(body,START)}
    checks={0x3d5e980:('mov','rbp, qword ptr [rdx]'),
      0x3d5e983:('mov','rbx, qword ptr [rdx + 8]'),
      0x3d5e987:('mov','r13, qword ptr [rdx + 0x10]'),
      0x3d5e9ab:('je','0x3d5ea36'),0x3d5e9de:('je','0x3d5ea92'),
      0x3d5ea95:('je','0x3d5eadf'),0x3d5ea9c:('mov','qword ptr [rcx + 0x10], rax'),
      0x3d5eaa0:('mov','eax, 1'),0x3d5eadf:('xor','eax, eax'),
      0x3d5eaf0:('mov','qword ptr [rcx + 8], rax'),
      0x3d5eafe:('mov','qword ptr [rcx], rax'),
      0x3d5eb46:('mov','rdi, r15'),0x3d5eb87:('lea','rdi, [rsp + 0x40]')}
    for va,pair in checks.items():assert (d[va].mnemonic,d[va].op_str)==pair,(hex(va),pair)
    return [{'va':hex(va),'bytes':d[va].bytes.hex(),'instruction':' '.join(pair)} for va,pair in checks.items()]

ROLES={
 0x64e61a0:'create_options',0x64e5b88:'destroy_options',0x64e6f60:'get_pinned',
 0x64df698:'strlen',0x64df640:'lossy_utf8',0x64e20d8:'free_error',
 0x64df480:'allocate',0x64df498:'allocation_error',0x64df508:'memcpy',
 0x64df4a0:'sized_free',0x3d59410:'drop_options',0x63f0a50:'unwind_resume'}
def symbol_role(s):
    for fragment,role in [('read_options_create','create_options'),('read_options_destroy','destroy_options'),
       ('get_pinned','get_pinned'),('strlen','strlen'),('from_utf8_lossy','lossy_utf8'),
       ('free_error','free_error'),('malloc','allocate'),('handle_error','allocation_error'),
       ('memcpy','memcpy'),('_rjem_sdallocx','sized_free'),('ReadOptions','drop_options'),
       ('_Unwind_Resume','unwind_resume')]:
        if fragment in s:return role
    raise AssertionError(('unbound source relocation',s))

def extract(p):
    e=ELFFile(io.BytesIO(p.read_bytes())); st=e.get_section_by_name('.symtab')
    found=[]
    for s in st.iter_symbols():
        if 'pinned_read' in s.name and s['st_info']['type']=='STT_FUNC' and isinstance(s['st_shndx'],int):
            sec=e.get_section(s['st_shndx']);assert s['st_value']==0 and s['st_size']==sec['sh_size']
            rs=[]
            for rsec in e.iter_sections():
                if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==s['st_shndx']:
                    stab=e.get_section(rsec['sh_link'])
                    for r in rsec.iter_relocations():
                        sym=stab.get_symbol(r['r_info_sym']);name=sym.name or e.get_section(sym['st_shndx']).name
                        assert r['r_info_type'] in [2,4,9,41,42] and r['r_addend']==-4
                        # The sole non-call reference must be the whole options error literal.
                        ins=next(i for i in decode(sec.data(),0) if i.address<=r['r_offset']<i.address+i.size)
                        if ins.mnemonic=='lea':
                            ds=e.get_section(sym['st_shndx']);payload=ds.data()[sym['st_value']:]
                            assert payload==OPTIONS_ERROR
                            role='options_error_literal'
                        else:assert ins.mnemonic=='call';role=symbol_role(name)
                        rs.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
                                   'symbol':name,'role':role,'instruction_offset':ins.address})
            found.append((sec.data(),rs,s.name))
    return found
OPTIONS_ERROR=b'Unable to create RocksDB read options. This is a fairly trivial call, and its failure may be indicative of a mis-compiled or mis-loaded RocksDB library.'

def build(folder):
    folder.mkdir(parents=True,exist_ok=True)
    run(['cc','-c',HERE/'stubs.c','-o',folder/'stubs.o'])
    common=['rustc','+1.95.0','--edition=2024','-C','opt-level=3','-C','overflow-checks=yes']
    run(common+['--crate-type=rlib','--crate-name=jem_shim','-o',folder/'libjem_shim.rlib',SHIM])
    run(common+['--crate-name=pinned_probe','-C','lto=thin','-C','codegen-units=1','-C','save-temps',
       '--extern',f'jem_shim={folder / "libjem_shim.rlib"}','-C',f'link-arg={folder / "stubs.o"}',
       '-o',folder/'probe',HERE/'candidate.rs'])
    found=[v for p in sorted(folder.glob('*.rcgu.o')) for v in extract(p)]
    assert len(found)==1
    return found[0]

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data));_,fs,_=fde_extents(data)
    fde=next(f for f in fs if f['start']==START);assert fde['end']==END and fde['section']=='.text'
    caller=next(CS.disasm(at(elf,0x3d4876c,5),0x3d4876c));assert caller.mnemonic=='call' and caller.operands[0].imm==START
    body=at(elf,START,END-START);witnesses=facts(body)
    assert at(elf,0x7bd742,152)==OPTIONS_ERROR
    dynamic={}
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            st=elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                dynamic[r['r_offset']]={'type':r['r_info_type'],'addend':r['r_addend'],
                 'symbol':st.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else None}
    transfers=[];branches=[];ins=decode(body,START);starts={i.address for i in ins}
    for i in ins:
        if i.mnemonic=='call':
            op=i.operands[0]
            if op.type==X86_OP_IMM:dest=op.imm;rel=None
            else:
                assert op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP
                dest=i.address+i.size+op.mem.disp;rel=dynamic[dest]
            transfers.append({'va':hex(i.address),'bytes':i.bytes.hex(),'destination':hex(dest),'role':ROLES[dest],'relocation':rel})
        elif i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in starts
            branches.append({'va':hex(i.address),'destination':hex(i.operands[0].imm),'kind':i.mnemonic})
    # Independently resolve the selected imports and native backend operations.
    expected={0x64e61a0:0x5d34c90,0x64e5b88:0x5d34d20,0x64e6f60:0x5d34e40}
    for slot,target in expected.items():assert dynamic[slot]['type']==8 and dynamic[slot]['addend']==target
    assert dynamic[0x64df698]['symbol']=='strlen' and dynamic[0x64df508]['symbol']=='memcpy'
    assert dynamic[0x64e20d8]['symbol']=='free'
    assert dynamic[0x64e61b8]['addend']==0x5d35010
    release=next(CS.disasm(at(elf,0x3d487cc,6),0x3d487cc))
    assert release.mnemonic=='call' and release.address+release.size+release.operands[0].mem.disp==0x64e61b8
    source,rels,name=build(WORK/'a');assert (source,rels,name)==build(WORK/'b')
    assert len(body)==569 and len(source)==458
    assert collections.Counter(r['role'] for r in rels if r['role']!='options_error_literal')==collections.Counter(t['role'] for t in transfers)
    controls={}
    for va,offset in [(0x3d5e9ab,1),(0x3d5e9de,1),(0x3d5ea95,0),(0x3d5eaa0,1)]:
        bad=bytearray(body);bad[va-START+offset]^=1
        try:facts(bad)
        except (AssertionError,KeyError):controls[hex(va)]='rejected by instruction facts, image hash bypassed'
        else:raise AssertionError('static corruption escaped')
    try:symbol_role('unrelated_backend_function')
    except AssertionError:controls['wrong_source_call']='rejected'
    else:raise AssertionError('symbol corruption escaped')
    result={'target_sha256':SHA,'reference_commit':'120f09890','fde':fde,'caller':{'va':hex(caller.address),'bytes':caller.bytes.hex()},
     'caller_pin_release':{'va':hex(release.address),'bytes':release.bytes.hex(),'slot':'0x64e61b8','target':'0x5d35010'},
     'target_bytes':len(body),'target_body_sha256':sha(body),'target_instructions':len(ins),
     'source_bytes':len(source),'source_body_sha256':sha(source),'source_symbol':name,
     'source_instructions':len(decode(source,0)),'comparison':'extent-mismatch; no aligned or normalized byte score',
     'witnesses':witnesses,'target_calls':transfers,'target_local_branches':branches,'compiler_relocations':rels,
     'controls':controls,'shim_sha256':sha(SHIM.read_bytes()),'options_error_sha256':sha(OPTIONS_ERROR),
     'versions':{'rustc':run(['rustc','+1.95.0','-Vv']).strip(),'cc':run(['cc','--version']).splitlines()[0],
       'capstone':capstone.__version__,'pyelftools':elftools.__version__}}
    (WORK/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    (WORK/'target.asm').write_text(asm(body,START), encoding="utf-8");(WORK/'source.asm').write_text(asm(source,0), encoding="utf-8");(WORK/'source-body.bin').write_bytes(source)
    for f in ['observations.json','target.asm','source.asm','source-body.bin']:
        if (HERE/f).exists():assert (HERE/f).read_bytes()==(WORK/f).read_bytes(),f
    env=os.environ.copy();env['CARGO_TARGET_DIR']=str(WORK/'cargo')
    for release in [False,True]:
        mode='release' if release else 'debug'
        run(['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path','src/evm-rpc/Cargo.toml']+(['--release'] if release else []),env)
        out=WORK/f'checks-{mode}'
        run(['rustc','+1.95.0','--edition=2021','--test',HERE/'checks.rs','--extern',f'evm_rpc={WORK / "cargo" / mode / "libevm_rpc.rlib"}',
             '-L',f'dependency={WORK / "cargo" / mode / "deps"}','-o',out]+(['-O'] if release else []))
        run([out])
    original=(ROOT/'src/evm-rpc/src/pinned_read.rs').read_text(encoding="utf-8")
    test=(HERE/'checks.rs').read_text(encoding="utf-8").replace('use evm_rpc::store::pinned_read::','#[path="mutant.rs"] mod recovered;\nuse recovered::')
    mutations={
      'error_precedence':('if let Some(error) = outcome.error {','if let Some(error) = outcome.error.filter(|_| outcome.pin.is_none()) {'),
      'skip_pin_release':('self.backend.destroy_pin(self.token);','let _ = self.token;'),
      'lose_replacement':('String::from_utf8_lossy(&bytes[..end]).into_owned()','String::from_utf8_lossy(&bytes[..end]).replace("�", "")'),
      'skip_error_free':('backend.free_error(error);','drop(error);'),
      'ignore_null_tail':('bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())','bytes.len()')}
    for label,(before,after) in mutations.items():
        assert original.count(before)==1
        folder=WORK/label;folder.mkdir(exist_ok=True)
        (folder/'mutant.rs').write_text(original.replace(before,after), encoding="utf-8");(folder/'checks.rs').write_text(test, encoding="utf-8")
        run(['rustc','+1.95.0','--edition=2021','--test',folder/'checks.rs','-o',folder/'test'])
        run([folder/'test'],good=False)
        print('source control rejected:',label)
    print('PASS: full FDE and direct edge; all call roles; two deterministic compiler builds; 3 debug + 3 release tests; 5 static + 5 source controls')
if __name__=='__main__':main()
