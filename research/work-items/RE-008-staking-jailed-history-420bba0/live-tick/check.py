"""Static #115 jail history and end_block edge checks. Run from repository root."""
import csv
import hashlib
from pathlib import Path
import capstone

target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3928", digest, "capstone", capstone.__version__)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ranges = {
    0x3c3f780: 0x3c403f7, 0x420bba0: 0x420bdc0,
    0x3ce1720: 0x3ce1b43, 0x3ceb040: 0x3ceb2ee,
}
with open("work/index/node-115-fde.tsv") as f:
    bounds = {int(r["start_va"],16): int(r["end_va"],16)
              for r in csv.DictReader(f, delimiter="\t")}
focus = [(0x3c3fb1f,0x3c3fb2e),(0x3c3fc75,0x3c3fc95),
         (0x3c3fe0b,0x3c3fe1a),(0x3c40170,0x3c40185),
         (0x420bcb4,0x420bda1),(0x3ce1755,0x3ce1761),
         (0x3ce1826,0x3ce1842),(0x3ceb146,0x3ceb181),(0x3ceb1a9,0x3ceb1b2)]
expected = {
    0x3c3fb1f:"lea rdi, [r14 + 0x150]", 0x3c3fb29:"call 0x420bba0",
    0x3c3fc80:"call 0x420b9c0", 0x3c3fc90:"call 0x3be6f50",
    0x3c3fe0b:"lea rax, [r14 + 0x180]", 0x3c40180:"call 0x39038f0",
    0x420bcdb:"mov rcx, qword ptr [rbx + 0x28]", 0x420bce9:"cmovae rax, rcx",
    0x420bcf4:"jb 0x420bd97", 0x420bd15:"call 0x3926e50",
    0x420bd3b:"call 0x3ce1720", 0x420bd56:"cmp rax, qword ptr [rbx + 0x48]",
    0x420bd80:"call 0x3ceb040", 0x3ce1755:"cmp rax, 0x20",
    0x3ce1835:"cmp rsi, 0x40", 0x3ceb1a9:"cmp rcx, 0x20",
}

def compare(data, report=False):
    found = {}
    for start, end in ranges.items():
        assert bounds[start] == end
        body = data[start-0x1000:end-0x1000]
        if report:
            print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
        for va, size, mnemonic, args in decoder.disasm_lite(body,start):
            op = (mnemonic+" "+args).strip()
            if va in expected:
                found[va] = op
            if report and any(a <= va < b for a,b in focus):
                print(hex(va), body[va-start:va-start+size].hex(),op)
        assert va+size == end
    return {k for k in expected if found.get(k) != expected[k]}

assert not compare(target, True)
copy = bytearray(target)
for va, index in [(0x3c3fb29,1),(0x420bcf4,1),(0x3ce1835,3),(0x3ceb1a9,3)]:
    pos = va-0x1000+index
    copy[pos] ^= 1
    assert compare(copy) == {va}
    print("rejected single bit change",hex(va+index))
    copy[pos] ^= 1
