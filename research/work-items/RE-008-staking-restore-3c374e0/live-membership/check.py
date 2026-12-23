"""Static #115 restore. Run from project root after make fde-index."""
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
ranges = {0x3c374e0:0x3c377a2, 0x451d9a0:0x451db49,
          0x3dc9ec0:0x3dca231, 0x3d6eee0:0x3d6f252}
expected = {
    0x3c374f4:"mov rax, qword ptr [rdi + 0xd0]",
    0x3c375d0:"call 0x451d9a0", 0x451d9ea:"call 0x3dc9ec0",
    0x3dc9f3a:"mov eax, dword ptr [rdx + 0x4c]",
    0x3dc9f44:"movups xmm0, xmmword ptr [rdx + 0x3c]",
    0x3c375d5:"mov rax, qword ptr [rbx + 0x180]",
    0x3c375f7:"lea rdi, [rbx + 0x1e8]", 0x3c3765f:"call 0x3d6eee0",
    0x3d6f0e9:"je 0x3d6f040", 0x3d6f14b:"call 0x35bdfb0",
    0x3d6f158:"je 0x3d6f040", 0x3d6f165:"call 0x455a9e0",
    0x3d6f16d:"je 0x3d6f040", 0x3c3766c:"je 0x3c376fd",
    0x3c37680:"add rbx, 0x180", 0x3c376b8:"call 0x39038f0",
    0x3c376c4:"jne 0x3c376a0", 0x3c37746:"jmp 0x3c37680",
}
controls = [(0x3dc9f44,3),(0x3d6f158,1),(0x3d6f16d,1),(0x3c376b8,1)]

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
            if report and (va in expected or m.startswith("j") or m=="call"):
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
