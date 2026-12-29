#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static interpretation only. No captured ELF or socket is executed."""
import hashlib, itertools, json, pathlib, subprocess, sys, tempfile
sys.dont_write_bytecode = True
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY = 0x5a6125a
STOPS = {0x5a6127c: 0, 0x5a6130f: 1, 0x5a6143f: 2}
RANGES = [(0x5a61239,0x5a6127c),(0x5a612cb,0x5a6130f),(0x5a61408,0x5a6143f)]
TOOLS = ['tools/x86_115.py', 'tools/elf_index.py', 'tools/fde_extents.py']
def sha(b): return hashlib.sha256(b).hexdigest()
def evidence(im):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    fde = im.exact_fde(0x5a60a50)
    rows=[]
    for a,b in RANGES:
        raw=im.blob[im.offset(a):im.offset(a)+b-a]
        ins=list(md.disasm(raw,a))
        assert sum(i.size for i in ins)==b-a
        rows.append(dict(start=hex(a), end=hex(b), offset=hex(im.offset(a)), sha256=sha(raw),
                         instructions=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]))
    return dict(target_sha256=DIGEST, fde=[hex(v) for v in fde],
                fde_sha256=sha(im.blob[im.offset(fde[0]):im.offset(fde[0])+fde[1]-fde[0]]),
                release_slot={'slot':'0x64df4a0','relative_addend':hex(im.relative()[0x64df4a0])},
                tools={s:sha((ROOT/s).read_bytes()) for s in TOOLS}, windows=rows)
def native(im, case, patches=None):
    word,state,cap,ptr,length,flag=case
    m=x.Machine(im,patches)
    base=x.HEAP_BASE+0x1000; sp=x.STACK_TOP-0x3000; active=base+0x11a0
    m.memory.reset(0x4000)
    m.regs=[x.POISON]*16
    for r,v in {x.RBX:base,x.RSP:sp,x.R12:active,x.R15:base+0xe50}.items():m.regs[r]=v
    for a,n,v in [(sp+0xf0,8,word),(sp+0xf8,8,ptr),(sp+0x100,8,length),
                  (base+0xe98,1,state),(base+0xe99,1,flag),(base+0xeb0,8,cap),
                  (base+0xeb8,8,ptr),(active,1,0x7b)]:m.memory.write(a,n,v)
    initial=bytes(m.memory.heap[:0x4000]); calls=[]
    def header(q):
        assert q.regs[x.RDI]==base+0xea0
        calls.append('header:3744')
    def body(q):
        assert q.regs[x.RDI]==base+0xed8
        calls.append('body:3800')
    def release(q):calls.append(f'free:{q.regs[x.RDI]}:{q.regs[x.RSI]}:{q.regs[x.RDX]}')
    m.calls={0x5a47120:header,0x5a462f0:body}
    m.slots={0x64df4a0:release}
    m.memory.statics[0x64df4a0]=0x64df4a0
    pc=ENTRY; visited=[]
    for _ in range(100):
        if pc in STOPS:break
        if not any(a<=pc<b for a,b in RANGES):raise AssertionError(f'unexpected exit {pc:x}')
        visited.append(pc)
        pc=m.step(x.decode(m.read_code,pc))
    else:raise AssertionError('step limit')
    exit=STOPS[pc]
    # All object bytes, not only selected outputs, must remain as modeled.
    expected=bytearray(initial)
    if exit==0:expected[active-x.HEAP_BASE]=3
    elif state==5:expected[base+0xe99-x.HEAP_BASE]=0
    assert bytes(expected)==bytes(m.memory.heap[:0x4000]), 'object mutation'
    assert m.regs[x.RBX]==base and m.regs[x.RSP]==sp
    if exit:
        assert m.memory.read(sp+0x30,8)==active
        assert m.memory.read(sp+0x28,8)==base+0xe50
        assert m.regs[x.R14]==word and m.regs[x.RBP]==1<<63
    else:
        assert m.regs[x.RAX]&255==3
        assert m.regs[x.R12]==active and m.regs[x.R15]==base+0xe50
    out=f'{exit} {m.memory.read(active,1)} {m.memory.read(base+0xe99,1)} '
    out+=f'{m.regs[x.R15] if exit else 0} {m.regs[x.R12] if exit else 0} '+(','.join(calls) or '-')
    return out,visited

def main():
    im=x.load_image(ROOT/'artifacts/node/115/hl-node',DIGEST)
    facts=evidence(im)
    assert facts==json.loads((P/'observations.json').read_text(encoding="utf-8")),'evidence drift'
    # Success capacities and adjacent niche values; impossible capacities are
    # dispatch-only probes, never passed to a real allocator or decoder.
    words=[0,1,255,2**32,2**63-1,2**63,2**63+1,2**63+2,2**64-1]
    cases=list(itertools.product(words,[0,1,2,3,4,5],[0,1,4096],[x.HEAP_BASE+0x3500],[0,1,65535],[0,1,0xa5]))
    with tempfile.TemporaryDirectory(prefix='.build-',dir=P) as tmp:
        exe=pathlib.Path(tmp)/'candidate'
        subprocess.run(['rustc','+1.95.0','--edition=2021','-C','opt-level=2',str(P/'candidate.rs'),'-o',str(exe)],check=True)
        rust=subprocess.run([str(exe)],input=''.join(' '.join(map(str,c))+'\n' for c in cases),text=True,capture_output=True,check=True).stdout.splitlines()
    assert len(rust)==len(cases)
    visited=set(); traces=[]
    for case,want in zip(cases,rust):
        got,seen=native(im,case); assert got==want,(case,got,want)
        visited.update(seen)
        # Keep every distinct outcome shape, with its first concrete witness.
        key=(case[0],case[1],case[2],case[4],case[5])
        traces.append(' '.join(map(str,key))+'\t'+got)
    raw='\n'.join(traces)+'\n'
    assert raw==(P/'comparisons.tsv').read_text(encoding="utf-8"), 'raw comparison drift'
    assert sha(raw.encode())==json.loads((P/'results.json').read_text(encoding="utf-8"))['trace_sha256'],'trace drift'
    controls=[('pending-branch',0x5a61273,0x74),('pending-state',0x5a61279,4),
              ('body-state',0x5a612ee,4),('header-state',0x5a612f7,4),
              ('error-branch',0x5a6130a,0x84),('release-zero-branch',0x5a6141e,0x75),
              ('release-flags',0x5a61428,0xd1),('clear-live',0x5a61435,1),
              ('body-error-branch',0x5a6143a,0x85)]
    for name,addr,value in controls:
        assert im.blob[im.offset(addr)]!=value
        detected=False
        for case,want in zip(cases,rust):
            try:
                got,_=native(im,case,{addr:value})
                if got!=want:detected=True;break
            except (AssertionError,x.Halt,x.EvidenceError):detected=True;break
        assert detected,name
        print('REJECTED',name,hex(addr))
    print(json.dumps(dict(cases=len(cases),mismatches=0,controls=len(controls),
                         interpreted_instructions=len(visited),trace_sha256=sha(raw.encode())),sort_keys=True))
if __name__=='__main__':main()
