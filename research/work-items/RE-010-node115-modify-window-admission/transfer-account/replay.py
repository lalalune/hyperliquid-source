"""Static dataflow over the two transfer prefixes. No target execution."""
import hashlib
import itertools
import re
import subprocess as sp
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3919', sha(image), cs.__version__)
print(sp.check_output(['readelf', '-v'], text=True).splitlines()[0])
frames = sp.check_output(['readelf', '-wf', node], text=True)
fde = {int(a, 16): int(b, 16) for a,b in re.findall(r'FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)', frames)}
section = next(line.split() for line in sp.check_output(['objdump','-h',node],text=True).splitlines()
               if ' .text ' in line)
size, va, _, off = (int(s,16) for s in section[2:6])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
M = 2**64-1


def decode(start):
    end = fde[start]
    assert va <= start < end <= va+size
    raw = image[start-va+off:end-va+off]
    print('FDE', hex(start), hex(end), sha(raw))
    code = {i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in code.values()) == len(raw)
    return code


def listing(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


rel = next(x for x in sp.check_output(['readelf','-Wr',node], text=True).splitlines()
           if x.startswith('00000000064dfb50 '))
assert 'GLOB_DAT' in rel and 'memcmp@GLIBC' in rel
print(rel)
rows = sp.check_output(['work/account3919/probe'], text=True).splitlines()
assert len(rows) == 6800
for fn, lo, go, done, selector, lookup, equal, empty, leaf, slot, caller in [
    (0x55806e0,0x558076f,0x55808b2,0x5580a23,0x5580794,0x558088c,
     0x5580844,0x55807b1,0x5580871,0x55807cb,0x5591630),
    (0x5580d10,0x5580d9f,0x5580eea,0x558136b,0x5580dcd,0x5580eac,
     0x5580e73,0x5580ded,0x5580e91,0x5580e04,0x5593810)]:
    refs = [i for i in decode(caller).values() if i.mnemonic=='call' and i.op_str==hex(fn)]
    assert len(refs)==3
    for i in refs:
        listing(i)
    code = decode(fn)
    for pc,i in code.items():
        if lo <= pc < go or done <= pc < done+14:
            listing(i)
    def dest(pc):
        return code[pc].operands[0].imm
    def after(pc):
        return pc + code[pc].size
    assert code[selector].mnemonic=='jno' and dest(selector)<lookup
    assert dest(lookup)==0x57f8ff0
    branch = after(after(lookup))
    assert code[branch].mnemonic=='jne' and dest(branch)==go
    assert dest(after(branch))==done
    assert after(slot)+code[slot].operands[1].mem.disp==0x64dfb50
    assert code[empty].mnemonic=='je' and code[leaf].mnemonic=='jb'
    assert dest(empty)==dest(leaf)
    assert code[equal].mnemonic in ('je','jne')
    hit = dest(equal) if code[equal].mnemonic=='je' else dest(after(equal))
    assert dest(after(hit))==done
    assert code[done].operands[1].imm==0 and code[after(done)].operands[1].imm==0x1a2
    # Reduce the decoded CFG to comparisons on a height-one fixture.
    # Signed overflow for 0 - tag occurs only at the signed minimum.
    def project(pos,tag,present,word,n,flip=False):
        signed = tag if tag < 2**63 else tag-2**64
        via_helper = -signed < 2**63
        if via_helper:
            pc = dest(branch) if word else dest(after(branch))
        else:
            pc = go
            if present:
                key = lambda v: bytes(pos)+bytes([v])+bytes(19-pos)
                children = [[32],[96],[160],[224]]
                keys = [64,128,192]
                for height in (1,0):
                    index = 0
                    for v in keys:
                        cmp = (key(n)>key(v)) - (key(n)<key(v))
                        if cmp==1:
                            index += 1
                            continue
                        taken = (cmp==0) == (code[equal].mnemonic=='je')
                        target = dest(equal) if taken != flip else dest(after(equal))
                        if target==hit:
                            pc = dest(after(hit))
                        break
                    if not height or pc==done:
                        break
                    keys = children[index]
        output = bytearray([165]*16)
        if pc==done:
            for inst in [code[done],code[after(done)]]:
                a,b = inst.operands
                start = a.mem.disp
                output[start:start+a.size] = b.imm.to_bytes(a.size,'little')
        return (int(pc==go),int(via_helper),int.from_bytes(output,'little'))
    blocked = mutations = 0
    for row in rows:
        *fields,raw = row.split()
        *args,cont,calls = map(int,fields)
        actual = (cont,calls,int(raw,16))
        assert actual==project(*args), row
        mutations += actual!=project(*args,flip=True)
        blocked += 1-cont
    assert mutations>0
    print(hex(fn),'cases',len(rows),'zero exits',blocked,'inverted equality mismatches',mutations)
print('probe sha256',sha(('\n'.join(rows)+'\n').encode()))
