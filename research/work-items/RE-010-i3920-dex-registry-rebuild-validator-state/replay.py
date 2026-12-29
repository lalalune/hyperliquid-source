#!/usr/bin/env python3
"""Static ELF checks and offline Rust tests; never execute captured instructions."""
import hashlib, io, json, os, shutil, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = [(0x2913750,0x291379c),(0x2913979,0x29139a9),
          (0x2913ad2,0x2913b28),(0x2913ea4,0x2913f48),
          (0x2913fe9,0x2914033),(0x22b3160,0x22b3298)]

def evidence():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest() == DIGEST
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
    def read(va, n):
        s = next(s for s in sections if s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size'])
        off = s['sh_offset'] + va-s['sh_addr']
        return data[off:off+n], off
    _, fdes, _ = fde_extents(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    windows = []
    insns = {}
    for a,z in RANGES:
        f = next(f for f in fdes if f['start'] <= a < z <= f['end'])
        full,_ = read(f['start'],f['end']-f['start'])
        decoded = list(md.disasm(full,f['start']))
        boundaries = {i.address for i in decoded} | {f['end']}
        assert a in boundaries and z in boundaries
        selected = [i for i in decoded if a<=i.address<z]
        body,offset = read(a,z-a)
        assert sum(i.size for i in selected)==len(body)
        insns.update({i.address:(i.mnemonic+' '+i.op_str).strip() for i in selected})
        windows.append(dict(start=hex(a),end=hex(z),file_offset=hex(offset),
            fde=[hex(f['start']),hex(f['end'])],body_sha256=hashlib.sha256(body).hexdigest(),
            bytes=body.hex(),instructions=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in selected]))
    facts={0x291397d:'cmp rcx, 0x65',0x2913981:'jb 0x2913ad2',
        0x291399f:'mov word ptr [rbx], 0x158',0x2913ad2:'movzx ebp, byte ptr [rsi + 0x20]',
        0x2913b11:'cmp qword ptr [rax + 0x378], r13',0x2913b18:'jne 0x2913ea4',
        0x2913b1e:'mov word ptr [rbx], 0x156',0x2913ea4:'test bpl, bpl',
        0x2913ea7:'je 0x2913f3c',0x2913ead:'mov byte ptr [rax + 0x468], 2',
        0x2913eb4:'mov rcx, qword ptr [rax + 0x10]',
        0x2913ee4:'call 0x22b3160',0x2913f20:'cmp r13, r15',
        0x2913f23:'je 0x2913fe9',0x2913f35:'call 0x2bee760',
        0x2913f3c:'mov byte ptr [rax + 0x468], 0',0x2913f43:'jmp 0x2914006',
        0x2914006:'mov word ptr [rbx], 0x1a2',0x22b31f0:'mov eax, 0x2710',
        0x22b31f5:'mul qword ptr [rsi + 0x50]',0x22b31f9:'jo 0x22b3247',
        0x22b3205:'jb 0x22b3256'}
    for a,expected in facts.items():
        if expected is not None: assert insns[a]==expected,(hex(a),insns.get(a),expected)
    table,offset=read(0x5fd4bc,28)
    targets=[0x5fd4bc+x for x in struct.unpack('<7i',table)]
    assert targets[3]==0x2913979
    relocs={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    assert relocs[0x64e6c18]==0x446b070
    return dict(target_sha256=DIGEST,windows=windows,
        dispatch=dict(table_va='0x5fd4bc',file_offset=hex(offset),bytes=table.hex(),targets=list(map(hex,targets)),selected_index=3,selected_raw_tag='0x8000000000000010'),
        lookup=dict(slot='0x64e6c18',target=hex(relocs[0x64e6c18])),
        limitation='Selected normal-path CFG and helper only; no native execution or compiled-byte identity.')

def rust_checks():
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true',CARGO_TERM_COLOR='never')
    def run(args, success=True):
        p=subprocess.run(args,cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        if (p.returncode==0)!=success:
            print(p.stdout);raise AssertionError((args,p.returncode))
        return p.stdout
    for profile in [[],['--release']]:
        out=run(['cargo','test','--offline','--locked','--manifest-path','src/dex-registry/Cargo.toml','--test','validator_disabled_state']+profile)
        assert '3 passed; 0 failed' in out
        print('Rust focused',profile or ['debug'],': 3 passed')
    # Independently rebuild the changed crate into two scratch targets.
    digests=[]
    for n in range(2):
        target=ROOT/f'work/worker38/build-{n}'
        run(['cargo','build','--offline','--locked','--release','--manifest-path','src/dex-registry/Cargo.toml','--target-dir',str(target)])
        digests.append(hashlib.sha256((target/'release/libdex_registry.rlib').read_bytes()).hexdigest())
    assert digests[0]==digests[1]
    print('Two-build rlib SHA-256:',digests[0])
    scratch=ROOT/'work/worker38/mutant'
    shutil.copytree(ROOT/'src/dex-registry',scratch,ignore=shutil.ignore_patterns('target'),dirs_exist_ok=True)
    manifest=scratch/'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('path = "../node115-',f'path = "{ROOT}/src/node115-'), encoding="utf-8")
    path=scratch/'src/registry.rs'; original=path.read_text(encoding="utf-8")
    start=original.index('    pub fn apply_validator_disabled(');end=original.index('    /// Scans across',start)
    arm=original[start:end]
    mutations=[('limit', 'name.len() > 100','name.len() >= 100'),
        ('tag', 'DisabledState::ValidatorDisabled','DisabledState::UserDisabled'),
        ('stored-pdi', 'slot.pdi.0 as u64','index.0 as u64'),
        ('multiply-overflow', '.checked_mul(10_000)', '.wrapping_mul(10_000).checked_add(0)')]
    for label,before,after in mutations:
        assert arm.count(before)==1
        path.write_text(original[:start]+arm.replace(before,after)+original[end:], encoding="utf-8")
        out=run(['cargo','test','--offline','--locked','--manifest-path',str(manifest),'--test','validator_disabled_state'],False)
        assert 'test result: FAILED.' in out, out
        print('Rust semantic mutant rejected:',label)
    path.write_text(original, encoding="utf-8")

if __name__=='__main__':
    got=evidence(); path=PACKET/'observations.json'
    if '--record' in sys.argv:
        path.write_text(json.dumps(got,indent=2)+'\n', encoding="utf-8")
    else:
        expected=json.loads(path.read_text(encoding="utf-8"));assert got==expected
        rejected=0
        for window in expected['windows']:
            original=bytes.fromhex(window['bytes'])
            for i in range(len(original)):
                corrupt=bytearray(original);corrupt[i]^=1
                assert hashlib.sha256(corrupt).hexdigest()!=window['body_sha256'];rejected+=1
        print('Static target/FDE/instruction/dispatch/GOT checks passed;',rejected,'one-byte window corruption controls rejected')
        print('No target instructions executed; raw compiler comparison unmeasured')
        if '--rust' in sys.argv: rust_checks()
