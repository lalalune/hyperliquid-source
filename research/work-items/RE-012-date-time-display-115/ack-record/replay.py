"""RE-001 #3906, static evidence and offline Rust comparison."""
import sys
import re
from pathlib import Path
from hashlib import sha256

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(packet.parent / "epoch-fallback"))
from replay import body, image, references, rela

def verify(a,z,expected,edges):
    ins = body(a,z)
    raw = b"".join(i.bytes for i in ins)
    if not (sha256(raw).hexdigest() == expected):
        raise AssertionError()
    ops = {i.address:i for i in ins}
    for site, dest in edges.items():
        i = ops[site]
        if not (i.mnemonic in ("call","je","jne") and i.operands[0].imm == dest):
            raise AssertionError()
        corrupt = bytearray(raw)
        corrupt[site-a+i.size-1] ^= 1
        if not (sha256(corrupt).hexdigest() != expected):
            raise AssertionError()
    print(len(edges),"edges verified, displacement mutations rejected")
    return ops

if __name__ == "__main__":
    a,z = 0x1596860,0x15972b3
    ops = verify(a,z,"bfb2892331181898274737571c6f2ecff27bb793e6c55c0664ec5878ef45ae64",
                 {0x1596bc5:0x15961f0,0x1596e7e:0x15961f0,0x1596b72:0x1596700,
                  0x1596c90:0x1596700,0x1596aea:0x1575400,0x1596b05:0x15970cb,
                  0x1596a09:0x1597111,0x1596ec4:0x1596f9a,0x1596ef2:0x159ab60,
                  0x1596f8d:0x159ab60,0x159700e:0x159ce10})
    caller = verify(0x151b190,0x151b385,"f8f5c612e201f1b7c41f010b7015b211559c0bdb8b1afbf197ee30dc490d2696",
                    {0x151b253:a})
    refs = dict(references(caller.values()))
    if not (refs[0x151b245]==0x465b03 and refs[0x151b24c]==0x63fc198):
        raise AssertionError()
    if not (image[0x465b03:0x465b0e]==b"BugAlertAck"):
        raise AssertionError()
    if not (image[0x4680ab:0x4680b8]==b"code_location"):
        raise AssertionError()
    if not (image[0x4680b8:0x4680da]==b"struct BugAlertAck with 2 elements"):
        raise AssertionError()
    for slot,addr,key,first,last in [
        (0x63fc198,0x465b0e,b"code_location",0x15969d3,0x15969e4),
        (0x63fc1a8,0x456640,b"last_seen_before",0x1596a64,0x1596a75)]:
        row, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{addr:x}$",rela,re.M)
        if not (int.from_bytes(image[slot-8192+8:slot-8192+16],"little")==len(key)):
            raise AssertionError()
        if not (image[addr:addr+len(key)]==key):
            raise AssertionError()
        if not (ops[first].bytes[-8:]==key[:8] and ops[last].bytes[-8:]==key[-8:]):
            raise AssertionError()
        print(row,key)
