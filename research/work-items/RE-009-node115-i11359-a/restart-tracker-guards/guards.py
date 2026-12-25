# SPDX-License-Identifier: MIT
"""Compare individual rustc functions under explicit per-site bindings."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'restart-optional-tree'))
from check import image, owners, node, cs
from unwind_compare_115 import Object, differences

if not __debug__:
    raise RuntimeError("requires assertions")
im = image()
data = Path(sys.argv[1]).read_bytes()
obj = Object(data)
print("object", sha256(data).hexdigest())
rel, = [s.split() for s in check_output(["readelf","-Wr",node],text=True).splitlines()
        if s.startswith("00000000064df4c0 ")]
assert rel[2:] == ["R_X86_64_RELATIVE","1680cab"]
print(rel)


def calls(a, size):
    f = im.frame(a)
    assert f["range"] == size
    print("VA",hex(a),"FDE",hex(f["fde"]),size,"sites",f["sites"])
    edges = {}
    for i in cs.disasm(im.body(a,size),a):
        if i.bytes[0] in (0xe8,0xe9) and i.size == 5:
            edges[i.address-a] = i.operands[0].imm
            if size != 3451 or i.address-a in (1283,3245):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size == a+size
    return edges


def compare(a, size, token, bindings):
    sec, = [s for s,k in obj.frame_places() if k==0 and token in obj.section_name(s)]
    src = obj.section(sec)
    tgt = im.body(a,size)
    assert len(src)==size
    cf,tf = obj.frame(sec,0),im.frame(a)
    diff = differences(cf,tf)
    assert diff == ([] if size==93 else ["personality"])
    if diff:
        assert (cf["personality"],tf["personality"]) == ("rust_eh_personality","0x5cad7b0")
    print(hex(a),obj.section_name(sec),cf,tf,"diff",diff)
    print("source",src.hex(),"target",tgt.hex())
    print("raw differences",[i for i,(x,y) in enumerate(zip(src,tgt)) if x!=y])
    fields = []
    for k,(kind,s,add) in sorted(obj.relocations(sec).items()):
        name = obj.symbol(s)
        role, = [b for b in bindings if b in name]
        assert kind == (9 if role=="panic_in_cleanup" else 4)
        assert add==-4 and src[k:k+4]==bytes(4)
        fields.append((k,bindings[role]+add-(a+k)))
        print(k,kind,name,add,hex(bindings[role]),fields[-1][1])
    assert len(fields)=={93:3,103:4,201:6}[size]

    def equal(body):
        j = 0
        for k,x in fields:
            if src[j:k]!=body[j:k] or body[k:k+4]!=x.to_bytes(4,"little",signed=True):
                return False
            j = k+4
        return src[j:]==body[j:]

    assert equal(tgt)
    for j in range(size):
        t = bytearray(tgt)
        t[j] ^= 1
        assert not equal(t)
    print("raw",sum(x==y for x,y in zip(src,tgt)),"resolved",size,"controls",size)


for owner,field,tree,ring,nxt,tr,qr,tg,qg in (
    (owners[0],0x1894240,0x2472a10,0x24fc440,0x2449200,0x2431960,0x24afea0,0x24365b0,0x24b36b0),
    (owners[1],0x4868880,0x524db80,0x585d3d0,0x51dc820,0x51ba980,0x57dd370,0x51c0c40,0x57e1510)):
    outer = calls(owner,3451)
    assert [k for k,v in outer.items() if v==field]==[1283,3245]
    for k in (1283,3245):
        arg = im.body(owner+k-7,7)
        print(hex(owner+k-7),arg.hex())
        assert arg.hex()=="488dbd20220000"
    pair = calls(field,136)
    assert (pair[52],pair[61])==(tree,ring)
    t,q = calls(tree,201),calls(ring,281)
    assert [t[k] for k in (97,140,151,182)]==[nxt,tr,nxt,tg]
    assert [q[k] for k in (112,144,191,240,256)]==[qr]*4+[qg]
    assert im.frame(ring)["sites"][:2]==[(112,5,207,0),(144,5,169,0)]
    for row in (tr,qr):
        assert im.frame(row)["range"]==276
        print("row",hex(row),sha256(im.body(row,276)).hexdigest())
    print("iterator extent",len(next(obj.section(s) for s,k in obj.frame_places()
                                     if "dying_next" in obj.section_name(s))),im.frame(nxt)["range"])
    b = dict(dying_next=nxt,inspect=tr,DropGuard=tg,_Unwind_Resume=0x63f0a50,
             panic_in_cleanup=0x64df4c0)
    compare(tree,201,"BTreeMap",b)
    compare(tg,93,"DropGuard",b)
    compare(qg,103,"Dropper",dict(b,inspect=qr))
