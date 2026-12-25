"""Static comparison of paired history iterator destructors and their guards."""
import hashlib
import json
import re
import subprocess
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_MEM, X86_OP_IMM

binary = Path('artifacts/node/115/hl-node')
data = binary.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert __debug__ and sha(data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
read = lambda opt: subprocess.check_output(['readelf',opt,binary],text=True)
text = next(l.split() for l in read('-WS').splitlines() if ' .text ' in l)
assert int(text[3],16)-int(text[4],16)==4096
frames = {int(a,16):int(b,16) for a,b in re.findall(r'pc=(\w+)\.\.(\w+)',read('-wf'))}
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
rels = [l.split() for l in read('-Wr').splitlines() if l.startswith(('00000000064df4a0 ','00000000064df4c0 '))]
assert [(int(l[0],16),l[2],l[3]) for l in rels]==[
    (0x64df4a0,'R_X86_64_RELATIVE','635de30'),(0x64df4c0,'R_X86_64_RELATIVE','1680cab')]


def body(a):
    return data[a-4096:frames[a]-4096]


def decode(a,b):
    rows = list(md.disasm(b,a))
    assert sum(i.size for i in rows)==len(b)
    return {i.address-a:i for i in rows}


def normalized(a,b,guard):
    ops = decode(a,b)
    edges = {}
    raw = bytearray(b)
    fields = []
    for k,i in ops.items():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm-a in ops
        if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:
            dest,off,n = i.operands[0].imm,i.imm_offset,i.imm_size
        elif any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands):
            dest,off,n = i.address+i.size+i.disp,i.disp_offset,i.disp_size
        else:
            continue
        assert n==4
        edges[k]=dest
        fields.append(k+off)
        raw[k+off:k+off+n]=bytes(n)
    expected = {0x19:0x51e32b0,0x39:0x64df4a0,0xa5:0x52505f0,0xb0:0x51e32b0,
                0xde:0x585c6e0,0x12f:0x64df4a0}
    if guard:
        expected.update({0x13d:guard,0x145:0x63f0a50,0x14a:0x64df4c0})
    else:
        expected[0x138]=0x63f0a50
    assert edges==expected,edges
    assert ops[0xfb].op_str=='rbp'
    assert ops[0xd5].mnemonic=='jo' and ops[0xd5].operands[0].imm==a+0x50
    return raw,fields


def dump(a):
    b=body(a)
    print('FDE',hex(a),hex(frames[a]),sha(b))
    for i in decode(a,b).values():
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())


if __name__=='__main__':
    print(sha(data),cs.__version__,rels)
    guards=[0x51c0b00,0x51c0e20]
    drops=[0x5252bc0,0x52546f0]
    for a,d in zip([0x5b7e150,0x5b8e9b0],drops):
        ops=decode(a,body(a))
        assert len(body(a))==646
        assert [k for k,i in ops.items() if i.mnemonic=='call' and i.op_str==hex(d)]==[0x1d8,0x234,0x256,0x273]
        for k in [0x143,0x18d]:
            assert ops[k].mnemonic=='je' and ops[k].operands[0].imm==a+0x1cb
        print('builder',hex(a),hex(frames[a]),sha(body(a)))
        for k,i in ops.items():
            if 0x121<=k<=0x1ee or i.op_str==hex(d):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    common=[]
    for pair,targets in [(guards,[None,None]),(drops,guards)]:
        results=[]
        for a,g in zip(pair,targets):
            dump(a)
            b=body(a)
            norm,fields=normalized(a,b,g)
            results.append(norm)
            common.append(norm[:0x114])
            rejected=[]
            for k in fields+[0xd5,0xcc,0xf1]:
                bad=bytearray(b)
                bad[k]^=1
                try:
                    assert normalized(a,bad,g)[0]==norm
                except AssertionError:
                    rejected.append(k)
                else:
                    raise ValueError(k)
            print('mask starts',fields,'rejected',rejected)
        assert results[0]==results[1]
        diffs=[i for i,(x,y) in enumerate(zip(*map(body,pair),strict=True)) if x!=y]
        print('bytes',len(norm),'raw differing offsets',diffs,'normalized',sha(norm))
    assert len(set(map(bytes,common)))==1
    print('shared normalized prefix',len(common[0]),sha(common[0]))
