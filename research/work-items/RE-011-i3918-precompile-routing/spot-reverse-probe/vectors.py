"""Derive keyed u64 fixtures from the #115 SipHash write and finish rounds."""
import hashlib
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import subprocess

node = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(node.read_bytes()).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
text = next(line.split() for line in subprocess.check_output(
    ["objdump", "-h", node], text=True).splitlines() if ".text " in line)
def decode(start, end):
    with node.open("rb") as f:
        f.seek(start - int(text[3], 16) + int(text[5], 16))
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(f.read(end-start), start))
    assert ins[-1].address + ins[-1].size == end
    return ins

finish = decode(0x47172c0, 0x4717433)
write = decode(0x45928c0, 0x4592903)
def immediates(code, op):
    return [int(i.op_str.split(", ")[1], 0) for i in code if i.mnemonic == op]
iv = immediates(finish, "movabs")
assert len(iv) == 4
assert [i.op_str for i in finish if i.mnemonic == "call"] == ["0x45927a0"]
assert immediates(write, "rol") == [13,16,32,17,21,32]
assert immediates(finish, "rol") == [13,16,32,17,21,32]*3 + [13,16,17,21,32]
assert immediates(finish, "shl") == [56]
assert any(i.op_str == "rsi, 0xff" for i in finish)
mask = 2**64-1
def rotate(x,n):
    return ((x << n) | (x >> (64-n))) & mask

def digest(a,b,key):
    s = [v ^ k for v,k in zip(iv, (a,b,a,b))]
    def mix(i,j,n):
        s[i] = (s[i]+s[j]) & mask
        s[j] = rotate(s[j],n) ^ s[i]
    def rounds():
        mix(0,1,13)
        mix(2,3,16)
        s[0] = rotate(s[0],32)
        mix(2,1,17)
        mix(0,3,21)
        s[2] = rotate(s[2],32)
    for block in (key,8 << 56):
        s[3] ^= block
        rounds()
        s[0] ^= block
    s[2] ^= 255
    for _ in range(3):
        rounds()
    return s[0]^s[1]^s[2]^s[3]

if __name__ == "__main__":
    for i in range(256):
        a,b = (i*0xabc01234def56789)&mask, (i*0x734598610abc1235)&mask
        print(a,b,*(digest(a,b,k) for k in (1,2,3,9)))
