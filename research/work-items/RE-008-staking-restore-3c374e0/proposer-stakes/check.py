"""Replay proposer signer input edges, from repository root."""
import csv
from hashlib import sha256
from pathlib import Path
import capstone

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
with open("work/index/node-115-fde.tsv") as f:
    bounds = {int(r["start_va"],16): int(r["end_va"],16)
              for r in csv.DictReader(f, delimiter="\t")}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
import struct

ranges={0x595cb30:0x595e5b8,0x595e5c0:0x595e80a,0x5b7fca0:0x5b7fe7e,
        0x543ec80:0x543ee47,0x4dc0200:0x4dc0321}
expected={
    0x595cb41:"mov r15, rcx",0x595cb64:"mov rdx, r15",
    0x595cb67:"call qword ptr [rip + 0xb8bbcb]",0x595cb74:"jne 0x595cbfd",
    0x595cbb2:"mov rdx, r15",0x595cbb5:"call qword ptr [rip + 0xb898f5]",
    0x595cbc2:"jne 0x595cbfd",0x595e759:"mov rax, qword ptr [rsi + 0x20]",
    0x595e796:"call 0x4dce480",0x595e7f5:"mov byte ptr [rbx], 0x28",
    0x595ccfb:"call 0x5b7fca0",0x595cd0b:"call 0x4dc0200",
    0x5b7fcc0:"call 0x543ec80",0x5b7fdb2:"call 0x543ec80",
    0x543ed99:"mov edx, 0x14",0x543edc9:"je 0x543ecc0",
    0x595cd32:"mov rsi, qword ptr [r14 + 0x70]",0x595cd4b:"call 0x521b4d0",
    0x595cdd9:"call 0x51d84e0",0x595d440:"add r12, qword ptr [rax + 0x18]",
    0x595d44b:"cmovb r12, rax",0x595d546:"add r12, qword ptr [rdx]",
    0x595d550:"cmovb r12, rax",0x595d586:"je 0x595e16b",
    0x595e16b:"xor eax, eax",0x595d58e:"sub r12, 0x3e8",
    0x595d595:"cmovae rax, r12",0x595d5a7:"div rsi",0x595d5ae:"div esi"}
for call,target in [(0x595cb67,0x595c3a0),(0x595cbb5,0x595e5c0)]:
    slot=call+6+struct.unpack_from("<i",data,call+2-4096)[0]
    offset,=[i for i in range(0x6be8,0x16a8b0,24) if struct.unpack_from("<Q",data,i)[0]==slot]
    assert struct.unpack_from("<QQq",data,offset)==(slot,8,target)
    print(hex(call),hex(slot),hex(target),hex(offset),data[offset:offset+24].hex())
controls=[(0x595cb67,2),(0x595cbb5,2),(0x595cbc2,0),(0x543ed99,1),
          (0x543edc9,1),(0x595d44b,2),(0x595d550,2),(0x595d58e,3),
          (0x595d595,2),(0x595d586,1)]
def check(image, report=False):
    found = {}
    for start,end in ranges.items():
        assert bounds[start] == end
        body = image[start-4096:end-4096]
        if report:
            print(hex(start), hex(end), sha256(body).hexdigest())
        for va,size,m,args in decoder.disasm_lite(bytes(body),start):
            op = (m+" "+args).strip()
            if va in expected:
                found[va] = op
            if report:
                print(hex(va),body[va-start:va-start+size].hex(),op)
        assert va+size == end
    return {k for k in expected if found.get(k) != expected[k]}

assert not check(data, True)
copy = bytearray(data)
for va,offset in controls:
    pos = va+offset-4096
    copy[pos] ^= 1
    assert check(copy) == {va}
    print("rejected",hex(va+offset))
    copy[pos] ^= 1
