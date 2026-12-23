"""Static execution stake projection edges, Linux #115."""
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
ranges={0x420b9c0:0x420bb9c,0x2af6580:0x2af714c,0x239a690:0x239a944}
expected={
    0x420b9d4:"movups xmm0, xmmword ptr [rdi]",0x420ba13:"lea rsi, [rbx + 0x10]",
    0x420ba77:"cmp qword ptr [rbx + 0x40], 0",0x420ba7e:"mov rsi, qword ptr [rbx + 0x30]",
    0x420ba92:"call 0x391c6a0",0x420baaa:"lea r15, [rbx + 0x48]",
    0x420bab3:"mov qword ptr [rsp + 0x60], rax",0x420babc:"mov qword ptr [rsp + 0x50], rax",
    0x420baf4:"lea rcx, [rsp + 0x20]",0x420baff:"call 0x3cdba10",0x420bb40:"call 0x3ceb5a0",
    0x2af69d8:"mov rax, qword ptr [r9 + 0xdd0]",0x2af6a8a:"lea rbp, [r9 + 0xd88]",
    0x2af6ac9:"je 0x2af6c27",0x2af6acf:"mov r14, qword ptr [r10 + 0x10]",
    0x2af6b6e:"add rcx, -0x50",0x2af6b7a:"lea rdx, [rax + 8]",
    0x2af6b83:"call 0x239a690",0x2af6b94:"cmp r13, r14",0x2af6b97:"jbe 0x2af6d6e",
    0x2af6b9d:"cmp qword ptr [rdx + 0x28], 0",0x2af6ba2:"je 0x2af6b34",
    0x2af6bb9:"call r15",0x2af6cd3:"call 0x239a690",
    0x2af6ce1:"cmp qword ptr [rdx + 0x28], 0",0x2af6ce6:"je 0x2af6c84",0x2af6d00:"call r13",
    0x239a69a:"dec rax",0x239a6f0:"movzx r8d, word ptr [rdx + 0x37a]",
    0x239a6f8:"mov rdx, qword ptr [rdx + r8*8 + 0x380]",
    0x239a7df:"movzx eax, word ptr [rdx + 0x378]",0x239a7ee:"lea rdx, [rax - 1]",
    0x239a8f2:"lea rax, [rcx + rax*8]",0x239a8f6:"lea rdx, [rdx + rdx*8]",
    0x239a8fe:"add rdx, 0x60"}
controls=[(0x420ba77,3),(0x420ba92,1),(0x420babc,4),(0x2af6b6e,3),
          (0x2af6b97,1),(0x2af6b9d,3),(0x2af6ce1,3),(0x239a7df,4),(0x239a8fe,3)]
for call,target in [(0x2af6adb,0x4dff980),(0x2af6c2f,0x4dff980)]:
    slot=call+7+struct.unpack_from("<i",data,call+3-4096)[0]
    print(hex(call),data[call-4096:call+7-4096].hex())
    offset,=[i for i in range(0x6be8,0x16a8b0,24) if struct.unpack_from("<Q",data,i)[0]==slot]
    assert struct.unpack_from("<QQq",data,offset)==(slot,8,target)
    print(hex(call),hex(slot),hex(target),hex(offset),data[offset:offset+24].hex())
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
            if report and (va in expected or m == "call"):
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
