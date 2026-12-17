"""Derive cursor fixtures from the invalid-type decoder, without executing it."""
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(packet.parent / "epoch-fallback"))
from replay import body, image, references, rela

caller = body(0x15961f0, 0x159632c)
peek = body(0x15763b0, 0x15766b7)
for ins, digest in [(caller, "0d040ace572d42a6054f9529e2a8b1b0a588d6ffce6cfbb47ef517e1d78f9c3f"),
                    (peek, "d8a1efeb6be008ea119dacbc60cc12bdf2c5532626f07e374f9b09725f29cb8b")]:
    raw = b"".join(i.bytes for i in ins)
    assert sha256(raw).hexdigest() == digest
    assert sha256(raw[:-1]+bytes([raw[-1]^1])).hexdigest() != digest
    print("final byte mutation rejected")
ops = {i.address:i for i in caller+peek}
for site, dest in [(0x15962fd,0x15763b0),(0x159630f,0x159ce10),(0x15766a1,0x159ce10),
                   (0x15765e0,0x15766c0),(0x1576696,0x1575390),(0x157660d,0x1575d40),
                   (0x1576675,0x1575d40)]:
    assert ops[site].mnemonic=="call" and ops[site].operands[0].imm==dest
slots = dict(references(caller+peek))
for site,dest in [(0x15765ca,0x5c54bd0),(0x157664a,0x5c50d80)]:
    row, = re.findall(rf"^{slots[site]:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(hex(site),row)
assert slots[0x15962ee]==0x63ff4a0
table = slots[0x15763e7]
assert table == 0x467b60
offsets = struct.unpack_from("<33i",image,table)
jumps = {91+i:table+v for i,v in enumerate(offsets)}
print(hex(table), image[table:table+132].hex())
print({chr(c):hex(v) for c,v in jumps.items() if v!=0x1576652})
assert {c:v for c,v in jumps.items() if v!=0x1576652} == {
    91:0x1576636,102:0x15763f8,110:0x157656b,116:0x15764f7,123:0x157662d}
for c,end in [(102,0x1576482),(116,0x1576560),(110,0x15765c0)]:
    tests = [i for i in peek if jumps[c]<=i.address<end and i.mnemonic=="cmp"
             and i.op_str.startswith(("r10b,", "al,"))]
    token = bytes([c]+[i.operands[1].imm for i in tests])
    assert token in (b"false",b"true",b"null")
    print(token, len(tests), "comparisons")
    for i in tests:
        branch=ops[i.address+i.size]
        assert branch.mnemonic=="jne" and branch.operands[0].imm==0x1576623
assert [ops[a].operands[1].imm for a in (0x15765d5,0x1576623,0x1576688)]==[5,9,10]
print("codes for truncated, mismatched and unrecognized inputs",5,9,10)
print("expectation",image[0x457c60:0x457c80])
