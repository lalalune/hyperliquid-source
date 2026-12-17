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
for start, end in [(0x5ab4390, 0x5ab5b4d), (0x2b788e0, 0x2b79e2e),
                   (0x5ab3a50, 0x5ab3b81), (0x2b698f0, 0x2b69ae1)]:
    row, = [r for r in frames.splitlines() if f"FDE cie=" in r and
            f"pc={start:016x}..{end:016x}" in r]
    print(row)
    for i in cs.disasm(data[start-4096:end-4096], start):
        ins[i.address] = i
    assert i.address + i.size == end


def show(start, end):
    while start < end:
        i = ins[start]
        print(hex(start), i.bytes.hex(), i.mnemonic, i.op_str)
        start += i.size
    assert start == end


for at, target in [(0x5ab4746, 0x5ab3a50), (0x5ab4a42, 0x5ab3a50),
                   (0x5ab53f8, 0x5ab3a50), (0x2b7971a, 0x2b698f0)]:
    assert ins[at].mnemonic == "call" and ins[at].op_str == hex(target)
    show(at, at + 5)
for a, b in [(0x5ab4a24, 0x5ab4a42), (0x5ab553f, 0x5ab555d),
             (0x2b79838, 0x2b79856), (0x5ab56ed, 0x5ab5710),
             (0x2b799e9, 0x2b79a0c), (0x5ab3a5e, 0x5ab3aa5),
             (0x2b6994d, 0x2b699a7), (0x5ab3b1f, 0x5ab3b23),
             (0x2b69a77, 0x2b69a7e)]:
    show(a, b)


def routes(table, first, resume, altered):
    raw = bytearray(data[table:table+16])
    if altered:
        raw[12:] = raw[:4]
    targets = [table + n for n in struct.unpack("<4i", raw)]
    print(hex(table), raw.hex(), [hex(t) for t in targets])
    return targets[0] == first and targets[3] == resume


for table, first, resume, add in [(0x939fd8, 0x5ab3a72, 0x5ab3a9d, 0x5ab3a80),
                                  (0x604b28, 0x2b69964, 0x2b699a0, 0x2b69977)]:
    assert ins[add].mnemonic == "lock add" and first < add < resume
    assert routes(table, first, resume, False)
    assert not routes(table, first, resume, True)
    print("rejected resume redirected to charge")
for addr in [0x5ab5700, 0x2b799fc]:
    n = int.from_bytes(ins[addr].bytes[1:], "little")
    assert n == 4_000_000 and ins[addr+5].mnemonic == "cmovb"
    assert ins[addr+9].op_str == "qword ptr [rbx + 0x80], rcx"
    print("payload, requested including header")
    for count in (0, 17, n-1, n, 2*n-1, 2*n+2, 2*n+3):
        print(count, 5 + min(2*n+3, (count//n+1)*n))
