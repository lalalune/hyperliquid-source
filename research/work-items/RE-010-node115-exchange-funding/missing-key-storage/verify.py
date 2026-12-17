"""Bind the exclusion miss vector to independently placed compiler outputs."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import capstone
import struct

w = Path("work/i3919/storage")
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(elf).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
print("Capstone", capstone.__version__)
slots = {}
for line in (w/"slots").read_text().splitlines():
    va, _, kind, destination = line.split()
    assert kind == "R_X86_64_RELATIVE"
    slots[int(va, 16)] = int(destination, 16)
bounds = {}
for line in (w/"fde").read_text().splitlines():
    start, end = line.split("pc=")[1].split("..")
    bounds[int(start, 16)] = int(end, 16)

def body(start, end):
    return elf[start-4096:end-4096]

jem = "RE-002-node115-jemalloc-source-link/linked-code.bin"
sources = {
    0x5962380: ("RE-002-node115-vecdeque-growth-link/linked-code.bin", 4700),
    0x5963650: ("RE-002-node115-alloc-vector-link/linked-code.bin", 54578),
    0x141e264: ("RE-001-node115-reserve-growth/linked.bin", 67),
    0x6355830: (jem, 50066),
    0x635a7a0: (jem, 70359),
    0x635de30: (jem, 84307),
}
total = 0
for start, (path, offset) in sources.items():
    target = body(start, bounds[start])
    source = (Path("research/work-items")/path).read_bytes()[offset:offset+len(target)]
    print(hex(start), path, offset, len(target), sha256(source).hexdigest())
    assert target == source
    total += len(target)
print("rechecked bytes", total)
ins = {}
for start, end in [(0x2bdfb78, 0x2bdfb9c), (0x2bdfd80, 0x2bdfda9),
                   (0x2bdfc87, 0x2bdfca0), (0x2bdfdc7, 0x2bdfde8),
                   (0x5962380, 0x59623e4), (0x5963650, 0x5963739),
                   (0x141e264, 0x141e279)]:
    for i in md.disasm(body(start, end), start):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).strip())
        ins[i.address] = i
    assert i.address+i.size == end

def resolve(call, table):
    assert call.mnemonic == "call" and call.bytes[:2] == b"\xff\x15"
    slot = call.address + call.size + call.operands[0].mem.disp
    return slot, table[slot]

for site, slot, dest in [(0x2bdfd9e, 0x64e78a0, 0x5962380),
                         (0x59623de, 0x64df498, 0x141e264),
                         (0x5963701, 0x64df480, 0x6355830),
                         (0x59636cb, 0x64df588, 0x635a7a0),
                         (0x2bdfde2, 0x64df4a0, 0x635de30)]:
    assert resolve(ins[site], slots) == (slot, dest)
    assert resolve(ins[site], {**slots, slot: dest+1}) != (slot, dest)
    print("edge and shifted target rejected", hex(site), hex(slot), hex(dest))
assert ins[0x59623b5].operands[0].imm == 0x5963650
# Same destination through a different slot fails physical call-site identity.
def call_bytes(slot):
    return b"\xff\x15"+struct.pack("<i", slot-0x2bdfda4)

aliases = [s for s, d in slots.items() if d == 0x5962380]
assert [s for s in aliases if call_bytes(s) == ins[0x2bdfd9e].bytes] == [0x64e78a0]
print("same-callee alternatives rejected", len(aliases)-1)
assert ins[0x596238d].op_str == "rax, [rsi + rsi]"
assert ins[0x596239b].mnemonic == "cmovae"
threshold = ins[0x5962391].operands[1].imm
minimum = ins[0x5962395].operands[1].imm
stride = ins[0x59623ac].operands[1].imm
assert stride == ins[0x59623a6].operands[1].imm == 8

def trace(floor):
    cap = 0
    for n in range(1, 10001):
        if n > cap:
            old = cap
            cap = cap*2 if cap*2 >= threshold else floor
            yield n, old, cap

rows = [tuple(map(int, line.split())) for line in
        check_output([w/"capacity"], text=True).splitlines()]
assert rows == list(trace(minimum))
assert rows != list(trace(minimum+1))
for length, old, new in rows:
    print(length, old, new, new*stride, "realloc" if old else "malloc")
print("changed minimum rejected")
