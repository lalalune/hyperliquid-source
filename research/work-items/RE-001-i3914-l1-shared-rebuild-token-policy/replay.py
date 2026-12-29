#!/usr/bin/env python3
"""Build authored Rust and inspect captured ELF statically; never execute it."""
import hashlib, io, json, os, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
R = P.parents[2]
sys.path.insert(0, str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x421b150, 0x421b192
CALLER, CALLER_END = 0x3c48b40, 0x3c49212

def sha(data): return hashlib.sha256(data).hexdigest()
def need(condition, text):
    if not condition: raise AssertionError(text)
def va(e, at, size):
    offsets=list(e.address_offsets(at,size));need(len(offsets)==1,'VA mapping')
    e.stream.seek(offsets[0]);return e.stream.read(size)
def extract(directory):
    found=[]
    for path in sorted(directory.glob('release/deps/policy*node115_token_name_gate*.rcgu.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':continue
        with path.open('rb') as f:
            e=ELFFile(f)
            for s in e.iter_sections():
                if s.name.startswith('.text.') and 'first_token_name' in s.name:
                    rel=e.get_section_by_name('.rela'+s.name)
                    rows=[dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],
                               symbol=e.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name)
                          for r in rel.iter_relocations()]
                    found.append(dict(hex=s.data().hex(),sha256=sha(s.data()),relocations=rows))
    need(len(found)==1,'unique complete compiler function')
    return found[0]
def compare(candidate, original):
    b=bytes.fromhex(candidate['hex']); rel=candidate['relocations']
    need(len(b)==len(original)==66,'complete extents')
    need([(r['offset'],r['kind'],r['addend']) for r in rel]==[(11,9,-4),(62,9,-4)],'actual relocations')
    need(rel[0]['symbol']=='malloc' and 'handle_error' in rel[1]['symbol'],'compiler callee identities')
    masked={n for r in rel for n in range(r['offset'],r['offset']+4)}
    need(all(x==y for n,(x,y) in enumerate(zip(b,original)) if n not in masked),'instruction bytes')
    return dict(source_bytes=len(b),target_bytes=len(original),nonrelocation_equal=58,relocation_bytes=8,
                raw_equal=b==original,callee_identity_closed=False)
def rejected(fn):
    try:fn()
    except AssertionError:return
    raise AssertionError('negative control accepted')
def inspect(candidate):
    data=(R/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==SHA,'target digest')
    e=ELFFile(io.BytesIO(data)); fdes={f['start']:f for f in eh_frame_records(data,sections(data))[1]}
    need(fdes[START]['end']==END and fdes[CALLER]['end']==CALLER_END,'FDE extents')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=[];dis=[];allins={}
    for start,end in [(CALLER,CALLER_END),(START,END)]:
        raw=va(e,start,end-start); ins=list(md.disasm(raw,start)); boundaries={i.address for i in ins}
        need(sum(i.size for i in ins)==len(raw),'complete decode')
        edges=[]
        for i in ins:
            allins[i.address]=i
            if i.group(capstone.CS_GRP_JUMP):
                need(i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm in boundaries,'CFG target')
                edges.append([hex(i.address),hex(i.operands[0].imm)])
            if 0x3c48c4c<=i.address<0x3c48ec1 or start==START:
                dis.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        rows.append(dict(start=hex(start),end=hex(end),fde=hex(fdes[start]['fde']),sha256=sha(raw),branches=edges))
    # Explicit branch/operand controls, separate from body hashes.
    expected={0x3c48c5a:('cmp','al, 5'),0x3c48c7b:('add','al, 5'),
              0x3c48c81:('jae','0x3c48ca0'),0x3c48c53:('je','0x3c48ca0'),
              0x3c48cb0:('cmp','dword ptr [rax], 0x45505948'),
              0x3c48cf6:('cmp','dword ptr [rax], 0x52525550'),
              0x3c48d3d:('cmp','byte ptr [rsp + 0x28], 8'),
              0x3c48d44:('cmp','byte ptr [rsp + 0x29], 8'),
              0x3c48e5c:('cmp','bpl, 1'),0x3c48e8d:('cmp','eax, 0xffff'),
              0x3c48e3b:('call','0x3cc6780')}
    for at,want in expected.items():need((allins[at].mnemonic,allins[at].op_str)==want,'semantic anchor '+hex(at))
    rels={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    bindings=[]
    for site,slot,dest in [(0x3c48d27,0x64e9668,START),(0x421b159,0x64df480,0x6355830),(0x421b18c,0x64df498,0x141e264)]:
        i=allins[site];need(i.address+i.size+i.operands[0].mem.disp==slot,'call slot')
        r=rels[slot];need(r['r_info_type']==8 and r['r_addend']==dest,'RELATIVE destination')
        bindings.append(dict(site=hex(site),slot=hex(slot),destination=hex(dest)))
    diagnostics={0x7bc0c6:'unexpected deployer',0x7bc0d9:'unexpected first token',0x7bc0ef:'unexpected second token',
                 0x7bc157:'cannot use canonical name',0x7bc170:'weiDecimals must be at least szDecimals + 5',0x7bc19b:'szDecimals too large'}
    for at,text in diagnostics.items():need(va(e,at,len(text))==text.encode(),'diagnostic')
    original=va(e,START,END-START); result=compare(candidate,original)
    mutated=dict(candidate,hex=(bytes([bytes.fromhex(candidate['hex'])[0]^1])+bytes.fromhex(candidate['hex'])[1:]).hex())
    rejected(lambda:compare(mutated,original))
    rejected(lambda:compare(dict(candidate,relocations=candidate['relocations'][:1]),original))
    rejected(lambda:compare(dict(candidate,hex=candidate['hex']+'00'),original))
    wrong=bytearray(original);wrong[22]^=1
    rejected(lambda:compare(candidate,wrong))
    rejected(lambda:need(sha(data[:-1])==SHA,'target digest'))
    files=['src/node115-token-id/name-gate/src/lib.rs','src/node115-token-id/name-gate/src/policy.rs','src/node115-token-id/name-gate/tests/policy.rs']
    record=dict(target_sha256=SHA,functions=rows,bindings=bindings,diagnostics={hex(a):t for a,t in diagnostics.items()},
                candidate=candidate,comparison=result,negative_controls=5,source_sha256={p:sha((R/p).read_bytes()) for p in files})
    return record,'\n'.join(dis)+'\n'
def main():
    os.chdir(R)
    out=R/os.environ.get('POLICY_TARGET_DIR','work/w40-policy-replay')
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_PROFILE_RELEASE_LTO='thin',RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo','+1.95.0','test','--offline','--locked','--release','--manifest-path',
                    'src/node115-token-id/name-gate/Cargo.toml','--target-dir',str(out),'-j2'],env=env,check=True)
    record,dis=inspect(extract(out))
    if sys.argv[1:]==['--record']:
        (P/'records.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text(dis, encoding="utf-8")
    else:
        need(not sys.argv[1:],'no arguments required')
        need(record==json.loads((P/'records.json').read_text(encoding="utf-8")),'record replay')
        need(dis==(P/'observations.asm').read_text(encoding="utf-8"),'disassembly replay')
    print(json.dumps(record['comparison'],sort_keys=True));print('Five negative controls rejected; complete FDEs and caller CFG checked.')
if __name__=='__main__':main()
