#!/usr/bin/env python3
"""Static #115 verification and tests of authored Rust. No target execution."""
from pathlib import Path
import hashlib, io, json, os, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE=ROOT/'src/node115-raw-history-retention/internal_storage.rs'
# Exact operand witnesses, checked independently of the complete-file digest.
WITNESSES={
 0x4c5f563:'4983fb0b', # unsigned parent count fence
 0x4c5f57c:'664183ff05', # first pivot decision
 0x4c5f583:'bd04000000',
 0x4c5f59f:'bd05000000',
 0x4c5f5b8:'bd06000000',
 0x4c5f5c0:'bf28020000', # internal allocation size
 0x4c5f6bb:'498d5701', # edge count = right key count + one
 0x4c5f6ec:'4881c6d0010000',
 0x4c5f712:'4c89b260010000', # child parent backlink
 0x4c5f719:'66898ac0010000', # child index, not count
 0x4c5fb69:'6641898dc2010000', # parent count
}
def analyze(data):
    sec=sections(data)
    def read(a,n):
        s=next(s for s in sec if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        off=s['offset']+a-s['address']; return data[off:off+n]
    for a,h in WITNESSES.items():
        assert read(a,len(bytes.fromhex(h))).hex()==h,hex(a)
    _,fds=eh_frame_records(data,sec)
    assert sorted((f['start'],f['end']) for f in fds if f['start'] in (0x4c5f1b0,0x51f32f0))==[(0x4c5f1b0,0x4c5fda6),(0x51f32f0,0x51f3414)]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ranges=[(0x4c5f4f1,0x4c5f50c),(0x4c5f52a,0x4c5f53c),(0x4c5f53c,0x4c5f94f),(0x4c5fa4a,0x4c5fc66),(0x51f3338,0x51f333d)]
    records=[]; listing=[]; edges=[]
    for a,b in ranges:
        code=read(a,b-a); instructions=list(md.disasm(code,a))
        assert sum(i.size for i in instructions)==len(code)
        records.append(dict(start=hex(a),end=hex(b),sha256=hashlib.sha256(code).hexdigest(),instructions=len(instructions)))
        for i in instructions:
            listing.append(f'{i.address:08x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip())
            if i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP):
                o=i.operands[0]; edge=dict(site=hex(i.address),kind=i.mnemonic)
                if o.type==capstone.x86.X86_OP_IMM: edge['destination']=hex(o.imm)
                elif o.type==capstone.x86.X86_OP_MEM: edge['slot']=hex(i.address+i.size+o.mem.disp)
                else: edge['register']=i.op_str
                edges.append(edge)
    elf=ELFFile(io.BytesIO(data)); relocations=[]
    for s in elf.iter_sections():
        if s['sh_type'] not in ('SHT_RELA','SHT_REL'):continue
        syms=elf.get_section(s['sh_link'])
        for r in s.iter_relocations():
            if r['r_offset'] in (0x64df480,0x64df508,0x64df568):
                relocations.append(dict(slot=hex(r['r_offset']),kind=r['r_info_type'],addend=r['r_addend'],symbol=syms.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''))
    assert sorted((r['slot'],r['symbol']) for r in relocations)==[('0x64df480',''),('0x64df508','memcpy'),('0x64df568','memmove')]
    return dict(fdes=[['0x4c5f1b0','0x4c5fda6'],['0x51f32f0','0x51f3414']],ranges=records,edges=edges,relocations=relocations), '\n'.join(listing)+'\n'
def run(args):
    print('+',' '.join(map(str,args)),flush=True);subprocess.run(list(map(str,args)),check=True)
def main():
    os.chdir(ROOT);data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==DIGEST
    obs,listing=analyze(data)
    assert obs==json.loads((P/'observations.json').read_text(encoding="utf-8"))
    assert listing==(P/'target.txt').read_text(encoding="utf-8")
    sec=sections(data)
    # Exercise operand guards without relying on the outer digest guard.
    for a,h in WITNESSES.items():
        s=next(s for s in sec if s['type']!=8 and s['address']<=a<s['address']+s['size'])
        changed=bytearray(data);changed[s['offset']+a-s['address']+len(bytes.fromhex(h))-1]^=1
        try:analyze(changed)
        except AssertionError:pass
        else:raise AssertionError('changed operand accepted')
    out=ROOT/'work/worker14-round7';out.mkdir(parents=True,exist_ok=True)
    run(['rustc','--version']);print('capstone',capstone.__version__,flush=True)
    hashes=[]
    for name in ('one','two'):
        d=out/name;d.mkdir(exist_ok=True)
        run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=history_internal','-C','opt-level=3',SOURCE,'-o',d/'libhistory_internal.rlib'])
        hashes.append(hashlib.sha256((d/'libhistory_internal.rlib').read_bytes()).hexdigest())
    assert hashes[0]==hashes[1]
    run(['rustc','--edition=2024','--test',P/'cases.rs','-o',out/'cases']);run([out/'cases'])
    source=SOURCE.read_text(encoding="utf-8")
    mutants=[('pivot','0..=4 => 4','0..=4 => 5'),('edge_count','moved + 1','moved'),('backlink','&(i as u16).to_le_bytes()','&((i + 1) as u16).to_le_bytes()')]
    for name,old,new in mutants:
        assert old in source,(name,old)
        d=out/name;d.mkdir(exist_ok=True);(d/'internal_storage.rs').write_text(source.replace(old,new), encoding="utf-8")
        tests=(P/'cases.rs').read_text(encoding="utf-8").replace('../../../src/node115-raw-history-retention/internal_storage.rs','internal_storage.rs')
        (d/'cases.rs').write_text(tests, encoding="utf-8")
        run(['rustc','--edition=2024','--test',d/'cases.rs','-o',d/'cases'])
        result=subprocess.run([d/'cases'],text=True,capture_output=True)
        (d/'failure.txt').write_text(result.stdout+result.stderr, encoding="utf-8")
        assert result.returncode!=0 and 'all_positions_payloads_and_backlinks ... FAILED' in result.stdout,name
        print('PASS rejected authored-source corruption:',name,flush=True)
    run(['cargo','test','--offline','--locked','--manifest-path','src/node115-raw-history-retention/Cargo.toml','-j2'])
    print(json.dumps(dict(target_sha256=DIGEST,source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),two_build_rlib_sha256=hashes[0],valid_cases=234,invalid_cases=8,operand_controls=len(WITNESSES),source_controls=len(mutants),ranges=obs['ranges']),indent=2))
    print('PASS static bindings and independent Rust tests; no native identity or target execution claimed')
if __name__=='__main__':main()
