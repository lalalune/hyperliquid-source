"""Static #115 hard-fork captures. Run from project root after make fde-index."""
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
# Section 9, SHT_RELA, checked against readelf -SW for this pinned ELF.
shoff, = struct.unpack_from("<Q",data,40)
assert struct.unpack_from("<H",data,58)[0] == 64
section = struct.unpack_from("<IIQQQQIIQQ",data,shoff+9*64)
assert (section[1],section[4],section[5],section[9]) == (4,0x6be8,0x163cc8,24)
offsets = [i for i in range(section[4],section[4]+section[5],24)
           if struct.unpack_from("<Q",data,i)[0] == 0x64e4f08]
pos, = offsets
def resolves(image):
    return struct.unpack_from("<QQq",image,pos) == (0x64e4f08,8,0x3c374e0)
assert resolves(data)
print(".rela.dyn file offset",hex(pos),data[pos:pos+24].hex())
ranges = {0x3c12800:0x3c12af5,0x420b9c0:0x420bb9c,0x420b900:0x420b9be}
expected = {
    0x3c128e7:"mov rsi, qword ptr [r12 + 0x30]",
    0x3c12910:"mov qword ptr [r12 + 0xdf0], rsi",
    0x3c12918:"lea r15, [r12 + 0xd88]",
    0x3c12923:"call 0x420b9c0",
    0x3c1292b:"call qword ptr [rip + 0x28d25d7]",
    0x3c12931:"mov rsi, qword ptr [r12 + 0x30]",
    0x3c12936:"mov qword ptr [r12 + 0xef8], rsi",
    0x3c1293e:"lea rdi, [r12 + 0xed8]",
    0x3c12946:"call 0x420b900",
    0x420baaa:"lea r15, [rbx + 0x48]",0x420baff:"call 0x3cdba10",
    0x420bb19:"cmp rax, qword ptr [rbx + 0x78]",0x420bb40:"call 0x3ceb5a0",
    0x420b916:"mov rsi, qword ptr [rbx + 0x30]",0x420b92a:"call 0x3926e50",
    0x420b950:"call 0x3ce1720",0x420b96b:"cmp rax, qword ptr [rbx + 0x48]",
    0x420b96f:"jbe 0x420b9a7",0x420b990:"call 0x3ceb040",
}
assert 0x3c12931 + 0x28d25d7 == 0x64e4f08
controls = [(0x3c12910,4),(0x3c12936,4),(0x3c12946,1),(0x420b96f,1)]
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
copy[pos+16] ^= 1
assert not resolves(copy)
print("rejected RELATIVE addend mutation")
