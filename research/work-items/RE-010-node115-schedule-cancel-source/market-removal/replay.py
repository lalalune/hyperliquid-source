import hashlib
import runpy
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ends={r["start"]:r["end"] for r in records}

def decode(lo,end):
    assert ends[lo]==end
    raw=image.get(lo,end-lo)
    ins=list(decoder.disasm(raw,lo))
    assert sum(i.size for i in ins)==len(raw)
    print("FDE",hex(lo),hex(end),len(raw),sha(raw))
    return ins

def line(i):
    return f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()


checks = 0
for caller, stop, site, base, slot, drop, tree, collect in [
    (0x23e33b0, 0x23e3674, 0x23e3608, 0x2dcb040, 0x40, 0x243a250, 0x26e0140, 0x234f350),
    (0x23e3680, 0x23e3b31, 0x23e3ac8, 0x2dcc500, 0x30, 0x243a2c0, 0x26e0540, 0x2361ce0),
]:
    instructions = {}
    for lo, end, begin, limit in [
        (caller, stop, site-21, site+32),
        (base, base+1125, base, base+1125),
        (tree, tree+348, tree, tree+348),
        (collect, collect+880, collect, collect+116),
    ]:
        for i in decode(lo, end):
            if begin <= i.address < limit:
                print(line(i))
                instructions[i.address] = i
    decisions = {
        site: f"call {base:#x}",
        site+5: "movabs rax, 0x8000000000000000",
        site+15: f"cmp qword ptr [rsp + {slot:#x}], rax",
        site+20: f"je {site+32:#x}",
        site+27: f"call {drop:#x}",
        base+0x2d: f"jno {base+0x105:#x}",
        base+0x4d: f"je {base+0x166:#x}",
        base+0xf1: f"jb {base+0x166:#x}",
        base+0x10b: "call 0x24c6ea0",
        base+0x149: f"call {tree:#x}",
        base+0x175: f"jmp {base+0x263:#x}",
        base+0x1a2: "imul rax, rcx, 0x70",
        base+0x1a6: "mov r13, qword ptr [rsi + rax + 0x18]",
        base+0x1f5: "cmp r8, r9",
        base+0x1f8: f"jae {base+0x34f:#x}",
        base+0x273: "cmp rax, 0x20",
        base+0x277: "setb dl",
        base+0x284: f"jne {base+0x3cd:#x}",
        base+0x312: f"call {collect:#x}",
        base+0x341: "mov qword ptr [r13 + 0x10], 0",
        base+0x365: "mov qword ptr [rbp + 0x10], rcx",
        base+0x36f: "call 0x24da350",
        base+0x374: "dec r12",
        base+0x377: "mov qword ptr [rbp + 0x18], r12",
        tree+0x86: "dec qword ptr [rax + 0x10]",
        collect+0x17: "imul rsi, r15, 0x70",
    }
    for va, expected in decisions.items():
        def matches(raw):
            inst = next(decoder.disasm(raw, va), None)
            return inst and (inst.mnemonic+" "+inst.op_str) == expected
        raw = bytearray(instructions[va].bytes)
        assert matches(raw), (line(instructions[va]), expected)
        raw[-1] ^= 1
        assert not matches(raw)
        print("reject", hex(va), raw.hex(), expected)
        checks += 1
print("rejected", checks)
