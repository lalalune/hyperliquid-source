"""Static receiver control flow for Linux node 115."""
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
ranges = {0x2cbfd10:0x2cc00be, 0x5acfd40:0x5ad0109, 0x5ad0110:0x5ad0626,
          0x4dc3980:0x4dc3d26,0x4dc6230:0x4dc6523,0x57f5db0:0x57f5ed1,
          0x57fb600:0x57fb721,0x4de4110:0x4de433d,0x4de3f20:0x4de4103,
          0x51d9aa0:0x51d9c4f,0x51d9e00:0x51d9fe9,0x595e5c0:0x595e80a,
          0x5b24e80:0x5b24fba}
expected = {
 0x2cbff63:"call 0x2af6580",0x2cbff76:"lea rdi, [rsp + 0x78]",
 0x2cbff7b:"mov rsi, qword ptr [rsp + 0xe8]",0x2cbff83:"mov rdx, qword ptr [rsp + 0xf0]",
 0x2cbff8b:"call 0x5acfd40",0x2cbff90:"mov rsi, qword ptr [rsp + 0x100]",
 0x2cbff98:"mov rdx, qword ptr [rsp + 0x108]",0x2cbffa0:"lea rdi, [rsp + 0x50]",
 0x2cbffa5:"call 0x5ad0110",0x2cbffc9:"mov edx, 0x90",
 0x5acfd57:"je 0x5acffed",0x5acfdf9:"call 0x4dc3980",
 0x5acfdfe:"cmp dword ptr [rsp + 0x28], 1",0x5acfe03:"jne 0x5acfea0",
 0x5acfe48:"call 0x521b4d0",0x5acff46:"call 0x51dc470",0x5acff53:"jmp 0x5acffe0",
 0x5acfebf:"call 0x521b4d0",0x5acffac:"call 0x51f2460",0x5acfdc1:"call 0x57ef2d0",
 0x5acffe0:"add r15, 0x20",0x5acffed:"cmp qword ptr [rbx + 0x18], 0x1f",
 0x5acfff2:"jb 0x5ad00b8",0x5ad0010:"cmp qword ptr [rbx + 0x18], 0x1e",
 0x5ad0015:"jbe 0x5ad00b8",0x5ad0021:"call 0x4de4110",
 0x5ad0136:"je 0x5ad053e",0x5ad01db:"call 0x5b24e80",0x5ad01e0:"add r14, 0x40",
 0x5ad01fe:"call 0x4dc6230",0x5ad0203:"cmp dword ptr [rsp + 0xc8], 1",
 0x5ad020b:"jne 0x5ad0270",0x5ad0226:"imul rax, rax, 0x38",
 0x5ad025b:"call 0x522e650",0x5ad0299:"call 0x522e650",0x5ad030b:"shl rax, 6",
 0x5ad0313:"add r13, 8",0x5ad0329:"call 0x582e850",0x5ad03a2:"call 0x521b4d0",
 0x5ad0437:"call 0x51ed5b0",0x5ad04c0:"call 0x57eec30",0x5ad0534:"call 0x521b4d0",
 0x5ad0539:"jmp 0x5ad0169",0x5ad053e:"cmp qword ptr [rbx + 0x18], 0x1f",
 0x5ad0543:"jb 0x5ad0583",0x5ad0560:"cmp qword ptr [rbx + 0x18], 0x1e",
 0x5ad0565:"jbe 0x5ad0583",0x5ad056d:"call 0x4de3f20",
 0x4dc3ac8:"call 0x57f5db0",0x4dc631d:"call 0x57fb600",
 0x57f5eaf:"jne 0x57f5eb5",0x57f5eb1:"xor eax, eax",
 0x57fb6ff:"jne 0x57fb705",0x57fb701:"xor eax, eax",
 0x4dc3b77:"mov r8d, 1",0x4dc3b81:"jne 0x4dc3cb0",
 0x4dc638d:"mov r8d, 1",0x4dc6397:"jne 0x4dc64b0",
 0x4de4148:"call 0x51d9aa0",0x4de3f53:"call 0x51d9e00",
 0x4de41f1:"mov qword ptr [r14 + 0x10], rsi",0x4de41f5:"dec rax",
 0x4de3ff4:"mov qword ptr [r14 + 0x10], rcx",0x4de3ff8:"dec rax",
 0x51d9ae0:"mov rax, qword ptr [rax + 0x170]",0x51d9e40:"mov rax, qword ptr [rax + 0x2d0]",
 0x595e759:"mov rax, qword ptr [rsi + 0x20]",0x595e760:"add rdx, 0x7d0",
 0x595e77c:"lea rdx, [r14 - 0xc8]",0x595e796:"call 0x4dce480",
 0x595e7c3:"add rax, -0x40",0x595e7c7:"lea rdx, [rax + 8]"}
for delta in (0,0x2800):
    for start,op in [(0x4dc3c35,"je "+hex(0x4dc3c53+delta)),
                     (0x4dc3c53,"mov r8d, 1"),(0x4dc3cb0,"mov qword ptr [rbx], r8")]:
        expected[start+delta]=op
controls=[(0x2cbff76,4),(0x5acfe03,1),(0x5ad020b,1),(0x5acffed,4),(0x5ad053e,4),
          (0x5ad0010,4),(0x5ad0560,4),(0x4dc3c53,2),(0x4dc6453,2),
          (0x51d9ae0,3),(0x51d9e40,3),(0x595e7c3,3)]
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

errors = check(data, True)
assert not errors, list(map(hex, errors))
copy = bytearray(data)
for va,offset in controls:
    pos = va+offset-4096
    copy[pos] ^= 1
    assert check(copy) == {va}
    print("rejected",hex(va+offset))
    copy[pos] ^= 1
