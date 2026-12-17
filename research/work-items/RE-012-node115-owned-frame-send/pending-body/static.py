"""#115 ELF VA, static only."""
import capstone as cs
import hashlib
import pathlib
import struct
import subprocess
import sys

elf = pathlib.Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(sha, sys.version, cs.__version__)
print(subprocess.check_output(["readelf", "-v"], text=True).splitlines()[0])
frames = subprocess.check_output(["readelf", "-wf", elf], text=True).splitlines()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
ins = {}
for a,b in [(0x5a59590,0x5a59630),(0x5ab5be0,0x5ab6cdc),(0x5ab6ce0,0x5ab6deb)]:
    row, = [r for r in frames if "FDE cie=" in r and f"pc={a:016x}..{b:016x}" in r]
    print(row)
    for i in md.disasm(data[a-4096:b-4096],a):
        ins[i.address] = i
        if any(lo<=i.address<hi for lo,hi in [
            (0x5a59590,0x5a59630),(0x5ab5d84,0x5ab5d96),(0x5ab5e85,0x5ab5eab),
            (0x5ab5f76,0x5ab605d),(0x5ab68bb,0x5ab68d6),(0x5ab6af1,0x5ab6b59),
            (0x5ab6d50,0x5ab6d8d),(0x5ab6dcb,0x5ab6dd6)]):
            print(hex(i.address),i.bytes.hex(),i.mnemonic + (" " + i.op_str if i.op_str else ""))
    assert i.address+i.size == b
rows = subprocess.check_output(["readelf","-Wr",elf],text=True).splitlines()
row, = [r for r in rows if r.startswith("00000000064df4a0 ")]
print(row)
assert row.split()[-2:] == ["R_X86_64_RELATIVE","635de30"]
for pc in [0x5a595bb,0x5a595dc,0x5a5960d,0x5a59622,0x5ab6b00,0x5ab6b15,0x5ab6b45]:
    i = ins[pc]
    assert i.bytes[:2] in [b'\xff\x15',b'\xff\x25']
    assert pc+6+struct.unpack("<i",i.bytes[2:])[0] == 0x64df4a0
for pc,op,arg in [
    (0x5ab6d5e,"call","0x5ab5be0"),(0x5ab6dd1,"call","0x5a59590"),
    (0x5ab68c5,"mov","byte ptr [rbx + 0x2e1], 3"),
    (0x5a59594,"cmp","byte ptr [rdi + 0x2e1], 3"),
    (0x5a595a7,"call","0x5a47700"),(0x5a595ac,"mov","rsi, qword ptr [rbx + 0x58]"),
    (0x5a595c1,"mov","rsi, qword ptr [rbx + 0x40]"),
    (0x5a595cb,"jo","0x5a595e2"),(0x5a595cd,"jae","0x5a595e2")]:
    i = ins[pc]
    assert (i.mnemonic,i.op_str)==(op,arg)
    changed = bytearray(i.bytes)
    changed[-1] ^= 1
    j = next(md.disasm(changed,pc))
    assert (j.mnemonic,j.op_str)!=(op,arg)
    print("rejected",hex(pc),changed.hex())
