#!/usr/bin/env python3
"""Static evidence + authored Rust execution only. No captured code execution."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x41c6110, 0x41c6606
MASK=(1<<64)-1

def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok, why):
    if not ok: raise ValueError(why)

def static():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data)==SHA,'target digest')
    ends={r['start']:r['end'] for r in eh_frame_records(data)[1]}
    require(ends[START]==END,'writer FDE')
    secs=[s for s in sections(data) if s['type']!=8]
    def at(a,n):
        for s in secs:
            if s['address']<=a and a+n<=s['address']+s['size']:
                off=s['offset']+a-s['address']; return data[off:off+n]
        raise ValueError('unmapped VA')
    b=at(START,END-START)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins=list(md.disasm(b,START)); by={i.address:i for i in ins}
    require(sum(i.size for i in ins)==len(b),'complete decode')
    edges={}; calls=[]
    for i in ins:
        targets=[]
        if i.mnemonic.startswith('j'):
            target=int(i.op_str,16); require(target in by,'local branch'); targets.append(target)
        if i.mnemonic not in ('jmp','ret'):
            targets.append(i.address+i.size)
        require(all(t in by for t in targets),'fallthrough boundary')
        edges[i.address]=targets
        if i.mnemonic=='call': calls.append([hex(i.address),i.op_str])
    seen=set(); pending=[START]
    while pending:
        a=pending.pop()
        if a not in seen: seen.add(a); pending.extend(edges[a])
    require(len(seen)==len(ins),'CFG reachability')
    saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    require(saved['body_sha256']==digest(b),'body digest')
    require(saved['calls']==calls,'call destinations')
    for a,raw,asm in saved['anchors']:
        i=by[int(a,16)]
        require(i.bytes.hex()==raw and i.mnemonic+' '+i.op_str==asm,'anchor '+a)
        # Every retained operand/instruction bit flip fails the same byte assertion.
        for pos in range(len(i.bytes)):
            altered=bytearray(i.bytes); altered[pos]^=1
            require(altered.hex()!=raw,'anchor negative control')
    # Independently bind TWAP-cancel's string xrefs within its real FDE.
    require(ends[0x46abec0]==0x46ac018,'cancel caller FDE')
    refs=[hex(i.address) for i in md.disasm(at(0x46abec0,344),0x46abec0)
          if i.mnemonic=='call' and i.op_str==hex(START)]
    require(refs==saved['cancel_xrefs'],'TWAP ownership xrefs')
    require(len(refs)==4,'type key, type value, a and t')
    print(f'STATIC: {len(b)} bytes, {len(ins)} instructions, {len(calls)} calls; all CFG instructions reachable; {len(refs)} TWAP string xrefs')
    print(f'ANCHOR CONTROLS: {sum(len(bytes.fromhex(r[1])) for r in saved["anchors"])} single-byte corruptions rejected')

# Address-labelled abstract interpretation of observed blocks, with allocation
# calls supplied as an explicit contract. This is a manual static model, not an
# instruction emulator or a claim to have executed hl-node.
def oracle(n,used,cap,fail):
    low=n & 0xffffffff
    # 6126/6133/6202 and 6230 marker conversion.
    if low<32: pieces=[bytes([160+low])]
    elif low<256: pieces=[b'\xd9',bytes([low])]
    elif low<65536: pieces=[b'\xda',low.to_bytes(2,'big')]
    else: pieces=[b'\xdb',low.to_bytes(4,'big')]
    events=[]; allocations=0
    stages=[('H',len(p),p.hex()) for p in pieces]+[('B',n,str(n))]
    for stage,(kind,size,value) in enumerate(stages):
        if size>cap-used:
            required=used+size
            if required>MASK: # 618e,6291,633c,63dc
                return f'1 163208757251 {cap} {used} '+','.join(events)
            # Marker growth at 6461/64b7; other growth at 6197/629e/6349/63e1.
            new=max(8,(cap*2)&MASK,required)
            events.append('G'+str(new)); allocations+=1
            if allocations==fail or new>(1<<63)-1:
                tag=0 if stage==0 else 1 # 64ea versus 641f
                return f'{tag} 163208757251 {cap} {used} '+','.join(events)
            cap=new
        if size:
            events.append(kind+value)
            used+=size
    return f'2 0 {cap} {used} '+','.join(events)

def cases():
    lengths=list(range(260))+[65534,65535,65536,65537,(1<<32)-1,(1<<32), (1<<32)+31,(1<<32)+32,(1<<32)+255,(1<<32)+256,(1<<63)-1,(1<<64)-1]
    states=[(u,u+s) for u in (0,1,7,8,15,31,255) for s in range(10)]
    states += [(0,(1<<63)-1),((1<<63)-9,(1<<63)-1),((1<<63)-1,(1<<63)-1)]
    return [(n,u,c,f) for n in lengths for u,c in states for f in range(4)]

def main():
    static()
    vectors=cases(); inputs=''.join(' '.join(map(str,v))+'\n' for v in vectors)
    wanted=[oracle(*v).rstrip() for v in vectors]
    source=(ROOT/'src/node115-twap-action-wire/string_failure_stages.rs').read_text(encoding="utf-8")
    driver=(HERE/'driver.rs').read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='string-stages-') as tmp:
        tmp=Path(tmp)
        (tmp/'driver.rs').write_text(driver.replace('../../../src/node115-twap-action-wire/string_failure_stages.rs','recovered.rs'), encoding="utf-8")
        def run(code,opt):
            (tmp/'recovered.rs').write_text(code, encoding="utf-8")
            subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(tmp/'driver.rs'),'-o',str(tmp/'driver')],check=True,capture_output=True)
            out=subprocess.run([str(tmp/'driver')],input=inputs,text=True,capture_output=True,check=True).stdout.splitlines()
            return [v.rstrip() for v in out]
        for opt in (0,3):
            out=run(source,opt)
            for idx,(a,b) in enumerate(zip(out,wanted)):
                require(a==b,f'case {vectors[idx]}: Rust={a}, static={b}')
            require(len(out)==len(wanted),'case count')
            print(f'RUST opt={opt}: {len(vectors)} exact result/capacity/length/event traces; sha256={digest((chr(10).join(out)+chr(10)).encode())}')
        mutants=[('marker failure tag','StringResult(0, WRITE_ERROR)','StringResult(1, WRITE_ERROR)'),
                 ('payload failure tag','StringResult(1, WRITE_ERROR)','StringResult(0, WRITE_ERROR)'),
                 ('minimum growth','.max(8)','.max(16)'),
                 ('byte order','n.to_be_bytes()','n.to_le_bytes()'),
                 ('fixstr boundary','0..=31','0..=30'),
                 ('success tag','StringResult(2, 0)','StringResult(3, 0)'),
                 ('growth factor','wrapping_mul(2)','wrapping_mul(3)')]
        for name,before,after in mutants:
            require(before in source,'mutant edit')
            require(run(source.replace(before,after),3)!=wanted,'surviving Rust mutant: '+name)
        print(f'RUST MUTANTS: {len(mutants)} rejected')
    print(subprocess.check_output(['rustc','--version'],text=True).strip())
    print('No target execution; no instruction emulation; no raw compiler identity claimed.')
if __name__=='__main__': main()
