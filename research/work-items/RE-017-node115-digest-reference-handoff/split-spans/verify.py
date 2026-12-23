"""Compare linear data flow in the two suffix-copy arms, statically."""
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP

if not __debug__:
    raise ValueError('assertions required')
base = Path(__file__).resolve().parent.parent.relative_to(Path.cwd())
pin = json.loads((base/'split-panic/results.json').read_text())
digest = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *cmd: subprocess.check_output(cmd, text=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


class Form(tuple):
    def __add__(self, other):
        return Form(a+b for a,b in zip(self,other,strict=True))

    def __mul__(self, k):
        return Form(a*k for a in self)

    def __sub__(self, other):
        return self + other * -1


basis = ['src','dst','head','first','second','rank','unit']
S,D,H,F,B,K,U = [Form(int(i==j) for j in basis) for i in basis]


def check(code, slot, native):
    start = min(code)
    stop = max(code) + code[max(code)].size
    paths = []
    covered = set()
    for late in (False,True):
        regs = dict(rdx=H,r13=H+F,r12=B,rax=K,rdi=D,r15=F+B-K)
        mem = {('r14',8):S, ('rsp',0 if native else 8):F+B-K}
        calls = []
        pc = start
        seen = set()
        condition = None
        stores = []
        while pc != stop:
            assert pc not in seen
            seen.add(pc)
            i = code[pc]
            pc += i.size
            op = i.mnemonic
            a = i.operands[0]
            name = i.reg_name

            def location(o):
                assert o.type==X86_OP_MEM and not o.mem.index and o.size==8
                return (name(o.mem.base),o.mem.disp)

            def value(o):
                if o.type==X86_OP_REG:
                    return regs[name(o.reg)]
                if o.type==X86_OP_IMM:
                    return U*o.imm
                return mem[location(o)]

            if op in ('jmp','jae'):
                assert a.type==X86_OP_IMM
                if op=='jae':
                    assert condition==K-F
                    if not late:
                        continue
                pc = a.imm
                continue
            if op=='call':
                assert a.type==X86_OP_MEM and a.mem.base==X86_REG_RIP and not a.mem.index
                assert pc+a.mem.disp==slot
                calls.append([regs[k] for k in ('rdi','rsi','rdx')])
                for k in ('rdi','rsi','rdx','rcx','rax'):
                    regs.pop(k,None)
                condition = None
                continue
            assert len(i.operands)==2
            b = i.operands[1]
            if a.type==X86_OP_MEM:
                assert op=='mov'
                key = location(a)
                mem[key] = value(b)
                if key[0]!='rsp':
                    stores.append([len(calls),*key,mem[key]])
                continue
            assert a.type==X86_OP_REG and a.size==8
            k = name(a.reg)
            if op=='mov':
                regs[k] = value(b)
            elif op=='lea':
                m = b.mem
                regs[k] = regs[name(m.base)] + regs[name(m.index)]*m.scale + U*m.disp
            elif op=='sub':
                regs[k] -= value(b)
                condition = regs[k]
            elif op=='add':
                regs[k] += value(b)
                condition = None
            else:
                assert op=='shl' and b.type==X86_OP_IMM
                regs[k] *= 1<<b.imm
                condition = None
        covered.update(seen)
        expected = ([[D,S+(K-F)*80,(B+F-K)*80]] if late else
                    [[D,S+(H+K)*80,(F-K)*80],[D+(F-K)*80,S,B*80]])
        assert calls==expected
        assert stores[0]==[len(calls),'r14',24,K] and len(stores)==5
        assert all(c==len(calls) and r=='rbx' for c,r,_,_ in stores[1:])
        assert [mem['rbx',o] for o in (0,8,16,24)]==[F+B-K,D,U*0,F+B-K]
        paths.append(dict(late=late,calls=calls,stores=stores))
    assert covered==set(code)
    return paths


def extract(path,native):
    data = path.read_bytes()
    if native:
        assert digest(data)==pin['target']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    frames = dict((int(a,16),int(b,16)) for a,b in re.findall(
        r'pc=(\w+)\.\.(\w+)',run('readelf','-wf',path)))
    loads = [[int(x,16) for x in l.split()[1:5]] for l in run('readelf','-Wl',path).splitlines()
             if l.strip().startswith('LOAD ')]
    slot = 0x64df508 if native else 0x53200
    rel, = [l for l in run('readelf','-Wr',path).splitlines() if l.startswith(f'{slot:016x} ')]
    assert rel.split()[2:]==['R_X86_64_GLOB_DAT','0000000000000000','memcpy@GLIBC_2.14','+','0']
    results = []
    for entry in ([pin['node'][i] for i in (0,5)] if native else pin['rust'][:1]):
        a = int(entry['start'],16)
        e = frames[a]
        off, = [o+a-v for o,v,_,z in loads if v<=a and e<=v+z]
        raw = data[off:off+e-a]
        assert digest(raw)==entry['sha256']
        lo,hi = (0x38f,0x45e) if native else (0x23a,0x2dc)
        body = raw[lo:hi]
        code = {i.address:i for i in md.disasm(body,a+lo)}
        assert sum(i.size for i in code.values())==len(body)
        paths = check(code,slot,native)
        controls = []
        for i in code.values():
            if i.mnemonic not in ('shl','jae','call'):
                continue
            bad = bytearray(body)
            idx = i.address-a-lo
            j = idx+(0 if i.mnemonic=='jae' else i.size-1)
            bad[j] ^= 1
            try:
                check({x.address:x for x in md.disasm(bad,a+lo)},slot,native)
            except AssertionError:
                controls.append([hex(i.address),i.mnemonic,j])
            else:
                raise ValueError(i.address)
        results.append(dict(fde=[hex(a),hex(e),digest(raw)],relocation=rel,
            asm=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in code.values()],
            paths=paths,controls=controls))
    return results


def build():
    with tempfile.TemporaryDirectory() as tmp:
        run('cargo','build','--locked','--offline','--release','--manifest-path',
            base/'history-rank/Cargo.toml','--target-dir',tmp)
        return extract(Path(tmp)/'release/retention',False)


if __name__=='__main__':
    for path,h in pin['sources'].items():
        assert digest(Path(path).read_bytes())==h
    node = extract(Path('artifacts/node/115/hl-node'),True)
    rust = build()
    assert rust==build()
    assert node[0]['paths']==node[1]['paths']
    print(json.dumps(dict(target=pin['target'],sources=pin['sources'],basis=basis,
                          node=node,rust=rust),indent=2))
