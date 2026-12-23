"""Static jail provider replay from repository root."""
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

def binding(blob):
    return [i for i in range(0x6be8,0x16a8b0,24)
            if struct.unpack_from("<QQq",blob,i)==(0x64e8738,8,0x595c3a0)]
slot, = binding(data)
print("RELA",hex(slot),data[slot:slot+24].hex())
assert 0x595cb6d+0xb8bbcb==0x64e8738
ranges={0x595c3a0:0x595c5f3,0x4dce7b0:0x4dce8a7,0x57f2b50:0x57f2c3a,
        0x4d38fd0:0x4d391a8,0x51f5470:0x51f561d}
expected={
    0x595c3aa:"mov r14, rdx",0x595c42b:"jb 0x595c53c",
    0x595c53c:"mov rax, qword ptr [rsi + 0x48]",0x595c540:"add rsi, 0x28",
    0x595c553:"add rdx, 0x7d0",0x595c561:"cmovae rcx, rdx",
    0x595c565:"lea rdx, [r14 - 0xc8]",0x595c56f:"cmova rdx, rax",
    0x595c576:"cmovb rdx, rax",0x595c57f:"call 0x4dce7b0",
    0x595c5ac:"add rax, -0x20",0x595c5c0:"call 0x51f5470",
    0x595c5ce:"mov byte ptr [rbx], 0x2e",0x595c5de:"mov byte ptr [rbx], 0x28",
    0x595c5e1:"mov qword ptr [rbx + 8], r14",
    0x4dce7e3:"call 0x4d38fd0",0x4dce7fa:"call 0x57f2b50",
    0x57f2b81:"jbe 0x57f2bf4",0x57f2bd7:"cmova rax, rdi",0x57f2c17:"cmova rdx, rsi",
    0x4d39027:"je 0x4d39043"}
controls=[(0x595c53c,3),(0x595c553,3),(0x595c565,3),(0x595c576,2),
          (0x595c5de,2),(0x57f2b81,0),(0x4d39027,0)]
assert bounds[0x595cb30]==0x595e5b8
caller=data[0x595cb67-4096:0x595cb76-4096]
assert caller[:6]==bytes.fromhex("ff15cbbb b800")
print("caller",hex(0x595cb67),caller.hex())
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
copy[slot+16] ^= 1
assert not binding(copy)
print("rejected RELATIVE addend mutation")
