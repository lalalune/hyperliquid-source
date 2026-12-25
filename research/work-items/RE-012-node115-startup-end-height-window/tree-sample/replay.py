"""Verify selected ELF facts, then compare the independent Rust trace."""
import hashlib
from pathlib import Path
import runpy
import sys
import capstone

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3927", digest, "Capstone", capstone.__version__)
api = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = api["Image"](data)
_, fdes = api["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
rows = {}
for start, end in [(0x595b1a0, 0x595b512), (0x5accff0, 0x5acd160), (0x543dab0, 0x543dc44)]:
    assert [(f["start"], f["end"]) for f in fdes if f["start"] < end and f["end"] > start] == [(start, end)]
    raw = image.get(start, end-start)
    ins = list(decoder.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    print("FDE", hex(start), hex(end), len(ins), hashlib.sha256(raw).hexdigest())
    rows.update({i.address: i for i in ins})

facts = {
    0x595b21f:"call qword ptr [rip + 0xb85743]",
    0x595b22f:"jne 0x595b263",
    0x595b2b9:"mov qword ptr [rsp + 0x98], 5",
    0x595b2ca:"lea rsi, [rsp + 0x50]",
    0x595b2d2:"call 0x5accff0",
    0x5acd001:"mov r15, qword ptr [rsi + 0x40]",
    0x5acd005:"mov rax, qword ptr [rsi + 0x48]",
    0x5acd009:"cmp rax, r15", 0x5acd00c:"cmovb r15, rax",
    0x5acd0dc:"call 0x543dab0",
    0x543db2e:"cmp qword ptr [rsp + 0x68], 0",
    0x543db34:"je 0x543db84", 0x543db40:"call 0x5152d00",
    0x543db50:"jo 0x543db84", 0x543db5c:"dec qword ptr [rsp + 0x68]",
    0x543db64:"call 0x595b520",
    0x543db20:"mov qword ptr [r14 - 8], r13", 0x543db24:"mov qword ptr [r14], rbp",
    0x543db2a:"add r14, 0x10", 0x543db95:"call 0x51ded00",
    0x595b2fd:"cmp byte ptr [rsi - 0x18], 0",
    0x595b304:"jne 0x595b2f0", 0x595b306:"mov r14, qword ptr [rcx - 0x20]",
    0x595b3a7:"cmovbe r14, r9", 0x595b3b8:"cmovbe r14, r9",
    0x595b3d6:"cmovbe r14, rcx",
}
assert image.relocs()[0x64e0968][:2] == (8, 0x1501290)
for a, text in facts.items():
    i = rows[a]
    print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.mnemonic + " " + i.op_str == text
for a, offset, byte in [(0x595b2b9,-4,6), (0x543db5c,2,0x44), (0x595b3a7,2,0x4e)]:
    raw = bytearray(rows[a].bytes)
    raw[offset] = byte
    i = next(decoder.disasm(raw,a))
    assert i.mnemonic + " " + i.op_str != facts[a]
    print("rejected", hex(a), raw.hex(), i.mnemonic, i.op_str)
budget = rows[0x595b2b9].operands[1].imm
expected = []
for n in [0,1,2,3,4,5,6,12,144,1729]:
    indices = list(reversed(range(n)))[:budget]
    for mask in range(32):
        values = [i*0x9e3779b97f4a7c15 % 2**64 for j,i in enumerate(indices) if mask >> j & 1]
        expected.append(f"{n} {mask} [{','.join(map(str,indices))}] {max(values,default='none')}")
for filename in sys.argv[1:]:
    lines = Path(filename).read_text().splitlines()
    assert lines == expected
    print("matched", len(lines), hashlib.sha256(Path(filename).read_bytes()).hexdigest())
assert len(sys.argv) == 3
