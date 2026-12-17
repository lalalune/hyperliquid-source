"""Static ELF checks only. Run from the repository root."""
import hashlib
import pathlib
import struct
import subprocess

import capstone

elf = pathlib.Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
frames = subprocess.check_output(["readelf", "-wf", elf], text=True)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {}
for start, end in [(0x2b7a290, 0x2b7b523), (0x5ab5be0, 0x5ab6cdc),
                   (0x47855c0, 0x4785a0a)]:
    row, = [r for r in frames.splitlines() if "FDE cie=" in r and
            f"pc={start:016x}..{end:016x}" in r]
    print(row)
    for i in cs.disasm(data[start-4096:end-4096], start):
        ins[i.address] = i
    assert i.address + i.size == end
def show(start, end):
    while start < end:
        i = ins[start]
        print(hex(start), i.bytes.hex(),  (i.mnemonic + " " + i.op_str).rstrip())
        start += i.size
    assert start == end


relocs = subprocess.check_output(["readelf", "-Wr", elf], text=True).splitlines()
row, = [r for r in relocs if r.startswith("00000000064e7798 ")]
print(row)
assert row.split()[2:] == ["R_X86_64_RELATIVE", "47855c0"]
for a,b in [(0x2b7a2d2,0x2b7a2d6),(0x2b7a31b,0x2b7a31f),
            (0x2b7a488,0x2b7a48c),(0x2b7a583,0x2b7a5dc),
            (0x2b7a686,0x2b7a6c3),(0x5ab5f63,0x5ab5f9b),
            (0x47855d8,0x47855f7)]:
    show(a,b)


def check(call, shift, code):
    return (code[:2] == b"\xff\x15" and
            call+6+struct.unpack("<i",code[2:])[0] == 0x64e7798 and
            ins[shift].op_str == "rax, 0x20" and
            all(not i.mnemonic.startswith(("j","ret","call")) for i in ins.values()
                if call+6 <= i.address <= shift))


for call, shift in [(0x2b7a696,0x2b7a6b8),(0x5ab5f70,0x5ab5f90)]:
    code = ins[call].bytes
    assert check(call,shift,code)
    wrong = bytearray(code)
    wrong[2] ^= 8
    assert not check(call,shift,wrong)
    print("rejected altered reporter slot",hex(call),wrong.hex())
