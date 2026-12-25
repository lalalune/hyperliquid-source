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
ranges={0x4dff980:0x4dffb62,0x5b8bda0:0x5b8c20c,0x37bf830:0x37bfc8e,
        0x451f060:0x451f264,0x5347960:0x5347aff}
expected={
    0x4dff98e:"mov r14, rcx",0x4dff991:"mov r15, rdx",0x4dff994:"mov edx, esi",
    0x4dff9a1:"call qword ptr [rip + 0x16e9361]",0x4dffa2e:"call 0x5b8bda0",
    0x4dffa3b:"call 0x4dc0200",0x4dffa40:"mov rax, qword ptr [r15 + 0x30]",
    0x4dffa8e:"mov qword ptr [rsp + 0x50], r14",0x4dffa9d:"call 0x451f060",
    0x4dffb04:"call 0x5347960",0x4dffb25:"movups xmmword ptr [rbx + 0x20], xmm0",
    0x4dffb31:"mov qword ptr [rbx + 0x30], rax",0x37bf876:"lea rdi, [r12 + 0xd0]",
    0x37bf896:"lea rax, [r14 + 0x3c]",0x37bf8a2:"cmove rax, rcx",
    0x37bfbb5:"call 0x4554cb0"}
controls=[(0x4dff9a1,2),(0x4dffa40,3),(0x4dffa9d,1),(0x4dffb25,3),
          (0x37bf876,4),(0x37bf896,3),(0x37bf8a2,2)]
for call,target in [(0x4dff9a1,0x4224b30)]:
    slot=call+6+struct.unpack_from("<i",data,call+2-4096)[0]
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
