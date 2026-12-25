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
ranges={0x2af6580:0x2af714c,0x239a110:0x239a3c4,0x22bad90:0x22baf8e,
        0x2506ac0:0x2506b50,0x2cbfd10:0x2cc00be,0x2af7150:0x2af77ee}
expected={
 0x2af65d0:"mov rax, qword ptr [r9 + 0xed8]",0x2af66b3:"mov rax, qword ptr [rdx]",
 0x2af66be:"mov qword ptr [rsp + 0x150], rax",0x2af66c6:"test al, 1",
 0x2af66d0:"je 0x2af683f",0x2af66d6:"mov r13, qword ptr [rdx + 8]",
 0x2af675d:"add rcx, -0x20",0x2af6775:"call 0x239a110",
 0x2af6786:"cmp rbx, r13",0x2af6789:"jbe 0x2af69a2",0x2af6795:"je 0x2af67b0",
 0x2af67ea:"call 0x22bad90",0x2af67ef:"mov qword ptr [rsp + 0xf0], rbx",
 0x2af6718:"inc rbx",0x2af68cd:"add rcx, -0x20",0x2af68e3:"call 0x239a110",
 0x2af68f7:"je 0x2af6910",0x2af694d:"call 0x22bad90",0x2af6888:"inc r15",
 0x2af69f6:"mov r10, qword ptr [rsp + 0x130]",0x2af6a22:"mov r10, qword ptr [rsp + 0x130]",
 0x2af6ac1:"test byte ptr [rsp + 0x150], 1",0x2af6acf:"mov r14, qword ptr [r10 + 0x10]",
 0x2af7015:"mov qword ptr [rax + 0x10], rcx",0x2af702c:"mov qword ptr [rax + 0x28], rcx",
 0x239a11a:"dec rax",0x239a170:"movzx r8d, word ptr [rdx + 0x16a]",
 0x239a178:"mov rdx, qword ptr [rdx + r8*8 + 0x170]",0x239a25f:"movzx eax, word ptr [rdx + 0x168]",
 0x239a26e:"lea rdx, [rax - 1]",0x239a372:"lea rax, [rcx + rax*8]",
 0x239a376:"lea rdx, [rdx + rdx*2]",0x239a37e:"add rdx, 0x60",
 0x22bad9f:"mov ecx, 0x14",0x22bae2d:"call 0x2506ac0",0x22bae44:"je 0x22baed7",
 0x22baede:"mov qword ptr [rbx + 0x10], 0",0x2506b1d:"mov ecx, dword ptr [rax + 0x10]",
 0x2506b28:"movups xmmword ptr [r12], xmm0",0x2506b30:"add r12, 0x14",
 0x2cbff40:"mov qword ptr [rsp], 0",0x2cbff63:"call 0x2af6580",
 0x2af7411:"mov qword ptr [rsp + 0x80], 1",0x2af7435:"call 0x2af6580"}
controls=[(0x2af66d6,3),(0x2af675d,3),(0x2af6789,1),(0x2af68cd,3),
 (0x2af6acf,3),(0x239a37e,3),(0x22baede,3),(0x2506b30,3),(0x2cbff63,1)]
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
