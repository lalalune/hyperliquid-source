#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline, no required arguments; run from repository root. Never executes target."""
import hashlib, json, os, pathlib, subprocess, tempfile, shutil, struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P = pathlib.Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, **kwargs):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
def uleb(b, i):
    n = shift = 0
    while True:
        v=b[i]; i+=1; n |= (v&127)<<shift
        if v<128: return n,i
        shift+=7

def validate(body, data):
    assert sha(body)==data['body_sha256'], 'complete-body corruption'
    decoded=[dict(address=hex(i.address),hex=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
             for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,0x1734ac0)]
    assert decoded==data['instructions'], 'instruction drift'
    assert sum(len(bytes.fromhex(i['hex'])) for i in decoded)==406
    ins={int(i['address'],16):i for i in decoded}
    # Branch and memory observations that ground the test oracle, not just a hash.
    for va, mnemonic, operands in [
        (0x1734aec,'cmp','rax, 2'),(0x1734af0,'jae','0x1734bf6'),
        (0x1734b04,'lea','edx, [rcx - 1]'),(0x1734b07,'cmp','edx, 2'),
        (0x1734b0a,'jae','0x1734bf2'),(0x1734bf2,'test','ecx, ecx'),
        (0x1734bf4,'jne','0x1734c09'),(0x1734c16,'test','al, al'),
        (0x1734c18,'jne','0x1734b10'),(0x1734b13,'movzx','esi, al'),
        (0x1734b2b,'test','rcx, rcx'),(0x1734b2e,'je','0x1734c20'),
        (0x1734b55,'mov','qword ptr [rsp + 0x98], 0'),
        (0x1734bd7,'mov','qword ptr [rsp + 0xa0], 1'),
        (0x1734beb,'call','0x5d004c0'),(0x1734bfb,'call','0x1732180'),
        (0x1734c43,'call','0x1732180'),(0x1734c4b,'call','0x63f0a50'),
    ]:
        assert (ins[va]['mnemonic'],ins[va]['operands'])==(mnemonic,operands)
    # Complete control flow has exactly these direct branch/call destinations.
    direct=[]
    for i in decoded:
        if (i['mnemonic'].startswith('j') or i['mnemonic']=='call') and i['operands'].startswith('0x'):
            direct.append((i['address'],i['operands']))
    assert len(direct)==12, direct
    return decoded

def object_body(path):
    with path.open('rb') as f:
        elf=ELFFile(f); section=elf.get_section_by_name('.text.reconstructed'); body=section.data()
        rel=elf.get_section_by_name('.rela.text.reconstructed'); symbols=elf.get_section(rel['sh_link'])
        relocations=[dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=symbols.get_symbol(r['r_info_sym']).name) for r in rel.iter_relocations()]
        return body,relocations

def main():
    # Manifest is mandatory: failure is never bypassed in standalone copies.
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,name=line.split('  ',1)
        assert '/' not in name and sha((P/name).read_bytes())==digest, name
    data=json.loads((P/'target.json').read_text(encoding="utf-8")); assert data['target_sha256']==DIGEST
    target=pathlib.Path.cwd()/'artifacts/node/115/hl-node'
    assert target.is_file(), 'Run at repository root with authenticated artifact available as data'
    assert sha(target.read_bytes())==DIGEST
    with target.open('rb') as f:
        elf=ELFFile(f)
        rel={hex(r['r_offset']):hex(r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
        for k,v in data['relative_relocations'].items(): assert rel[k]==v
        for r in data['ranges']:
            f.seek(r['offset']); assert f.read(r['length']).hex()==r['hex'],r['label']
    body=bytes.fromhex(data['ranges'][0]['hex']); decoded=validate(body,data)
    fde=next(r for r in data['ranges'] if r['label']=='FDE'); fb=bytes.fromhex(fde['hex'])
    assert int(fde['va'],16)+8+struct.unpack_from('<i',fb,8)[0]==0x1734ac0
    assert struct.unpack_from('<I',fb,12)[0]==406
    lsda=bytes.fromhex(data['ranges'][-1]['hex']);assert lsda[:2]==b'\xff\x9b'
    _,i=uleb(lsda,2);assert lsda[i]==1;i+=1
    length,i=uleb(lsda,i);end=i+length;callsites=[]
    while i<end:
        row=[]
        for _ in range(4): v,i=uleb(lsda,i);row.append(v)
        callsites.append(row)
    assert i==end
    assert callsites==[[83,221,379,0],[304,25,0,0],[329,48,379,0],[382,10,400,1],[392,14,0,0]],callsites
    # Corrupt every byte of the entire target wrapper, including cold blocks.
    for i in range(len(body)):
        changed=bytearray(body);changed[i]^=1
        try: validate(changed,data)
        except AssertionError: pass
        else: raise AssertionError(f'accepted changed target byte {i}')
    tool=run(['rustc','+1.95.0','--version'],check=True).stdout.strip()
    assert tool=='rustc 1.95.0 (59807616e 2026-04-14)'
    flags=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','panic=unwind']
    # Build in distinct absolute paths; all object code and relocation records must agree.
    with tempfile.TemporaryDirectory(prefix='h2-error-',dir=P) as tmp:
        scratch=pathlib.Path(tmp); built=[]
        for name in ['a','nested/b']:
            d=scratch/name;d.mkdir(parents=True)
            shutil.copyfile(P/'wrapper.rs',d/'wrapper.rs')
            result=run(flags+['--crate-type=lib','--emit=obj','--crate-name','h2_wrapper',str(d/'wrapper.rs'),'-o',str(d/'wrapper.o')],check=True)
            built.append(object_body(d/'wrapper.o'))
        assert built[0]==built[1], 'absolute source-path drift'
        test=run(flags+['--test',str(P/'tests.rs'),'-o',str(scratch/'tests')],check=True)
        tested=run([str(scratch/'tests'),'--test-threads=1'],check=True);print(tested.stdout.strip())
        source=(P/'wrapper.rs').read_text(encoding="utf-8")
        mutants={
          'level-boundary':('load(Ordering::Relaxed) < 2','load(Ordering::Relaxed) < 1'),
          'zero-interest':('else if interest != 0 {','else if interest == 0 {'),
          'cached-interest':('interest.wrapping_sub(1) < 2','interest.wrapping_sub(1) < 1'),
          'registration-result':('interest = registered;','interest = u8::from(registered != 0);'),
          'fieldset-check':('fields[1] == 0','fields[1] != 0'),
          'field-index':('index: 0 }','index: 1 }'),
          'parent-tag':('parent_tag: 1,','parent_tag: 0,'),
          'cleanup-suppressed':('unsafe { cleanup(self) }','{}'),
        }
        controls=[]
        for name,(old,new) in mutants.items():
            assert source.count(old)==1,(name,old)
            d=scratch/name;d.mkdir();(d/'wrapper.rs').write_text(source.replace(old,new), encoding="utf-8");shutil.copyfile(P/'tests.rs',d/'tests.rs')
            run(flags+['--test',str(d/'tests.rs'),'-o',str(d/'tests')],check=True)
            result=run([str(d/'tests'),'--test-threads=1']);assert result.returncode!=0,name
            controls.append(name)
        candidate, relocations=built[0]
        report=dict(target_sha256=DIGEST,target_start='0x1734ac0',target_length=len(body),candidate_length=len(candidate),raw_equal=body==candidate,
                    comparison_mode='extent-mismatch' if len(body)!=len(candidate) else 'unequal',normalization_masks=[],
                    candidate_sha256=sha(candidate),candidate_hex=candidate.hex(),relocations=relocations,
                    target_sha256_body=sha(body),tools=dict(rustc=tool,capstone=__import__('capstone').__version__,pyelftools=__import__('elftools').__version__),
                    independent_build_paths_equal=True,lsda_callsites=callsites,target_byte_corruptions_rejected=len(body),source_mutants_rejected=controls)
        print(json.dumps(report,indent=2))
if __name__=='__main__': main()
