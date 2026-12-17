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
for start, end in [(0x5ab4390, 0x5ab5b4d), (0x477f8c0, 0x4780322),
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
for at, slot, target in [(0x5ab57d5, 0x64e7790, 0x477f8c0),
                         (0x5ab594e, 0x64e7798, 0x47855c0)]:
    i = ins[at]
    assert i.bytes[:2] == b"\xff\x15"
    assert at+6+struct.unpack("<i", i.bytes[2:])[0] == slot
    row, = [r for r in relocs if r.startswith(f"{slot:016x} ")]
    print(row)
    assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
for a,b in [(0x5ab57a7,0x5ab5846),(0x5ab586c,0x5ab58ae),
            (0x5ab593d,0x5ab5954),(0x47855c0,0x47855fd)]:
    show(a,b)


def valid(changes):
    def op(a):
        return changes.get(a, ins[a].bytes.hex())
    return (op(0x5ab57f8) == "0f858c000000" and
            op(0x5ab588a) == "4c8bb424d0000000" and
            op(0x5ab589b) == "488b4370" and
            op(0x5ab5946) == "4c89f6" and op(0x5ab5949) == "488b542408" and
            op(0x47855db) == "f048017010" and op(0x47855e4) == "f048015010" and
            op(0x47855ed) == "f048ff4010")


assert valid({})
for addr, mutation in [(0x5ab57f8,"0f848c000000"), (0x5ab588a,"4c8bb424c0000000"),
                       (0x47855ed,"f048ff4810")]:
    assert not valid({addr: mutation})
    print("rejected", hex(addr), mutation)
