import hashlib
import runpy
from pathlib import Path
import capstone

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ends={r["start"]:r["end"] for r in records}
# Full FDE controls. The tree iterator and lookup are shown only at
# the size and value projection sites used in this claim.
expected = {
    0x242dfc0:(388,"4b25d0b61368e881b848a0fcf1a714253634d3d6eaaaf922ed82edb7ef2be8f0"),
    0x242e150:(388,"2461034d8f4ccc999dfef363c83632404185bdb4fc82f28c967d3b906c7b4623"),
    0x24fc7a0:(333,"48f5e246042bc919236df4dc61e2088be33e41f0e7ef3569d45899081b745eb8"),
    0x244b6e0:(938,"4610d4d89de608c8db99b5c1bd386c328139a9b0506dc4fce40bf3107717fe0d"),
    0x2389d20:(537,"8e494821fc3c7b20c9a347d8c04e6931faa50b802cfa7ca5212b67b715dbbf36"),
}
for va,(size,pin) in expected.items():
    assert ends[va] == va + size
    raw = image.get(va,size)
    assert sha(raw)==pin
    print("FDE",hex(va),hex(ends[va]),pin)
    ins = list(decoder.disasm(raw,va))
    assert sum(i.size for i in ins)==size
    if size==388:
        assert [i.op_str for i in ins if i.mnemonic=="call" and i.op_str.startswith("0x")] == [
            "0x24fc7a0","0x244b6e0","0x244b6e0","0x63f0a50"]
    for i in ins:
        if size<=388 or 0x244b7bc<=i.address<0x244b80e or 0x2389ee1<=i.address<0x2389ef7:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

for addr,op in {
    0x242e0b5:"imul rcx, qword ptr [rsp + 0x18], 0xd8",
    0x242e0cc:"cmp dword ptr [rax + rcx + 0x60], 2",
    0x242e0d8:"mov rsi, qword ptr [rbp + rdx + 0x90]",
    0x242e0f3:"mov rsi, qword ptr [r13 + rbp + 0x58]",
    0x242e0ea:"shl rsi, 3",0x242e107:"shl rsi, 5",
    0x242e02f:"imul rsi, r15, 0xe0",
    0x24fc82f:"cmp dword ptr [r14 + 8], 2",
    0x24fc83c:"mov rsi, qword ptr [r13 + r14 + 0x38]",
    0x24fc854:"mov rsi, qword ptr [r13 + r14 + 0x60]",
    0x24fc8a3:"cmp dword ptr [r13 + 8], 2",
    0x24fc8b0:"mov rsi, qword ptr [r12 + r13 + 0x38]",
    0x24fc8cb:"mov rsi, qword ptr [r12 + r13 + 0x60]",
    0x244b7bc:"mov r12d, 0x9b0",0x2389ef3:"add rdx, 0x60",
}.items():
    def matches(b):
        i = next(decoder.disasm(b,addr),None)
        return i and i.mnemonic+" "+i.op_str==op
    b = next(decoder.disasm(image.get(addr,15),addr)).bytes
    assert matches(b),op
    b[-1] ^= 1
    assert not matches(b)
    print("reject",hex(addr),b.hex(),op)
