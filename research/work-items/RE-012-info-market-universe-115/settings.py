"""Check the #115 settings slot, the caller families and the two scalar defaults."""
import runpy
import struct
from pathlib import Path

market = runpy.run_path(str(Path(__file__).with_name("census.py")))
q, require = market["q"], market["require"]
n = q["Image"](q["NODE"])
print("node115", q["SHA"])

# Restrict to ff 15 disp32 in .text, then verify real instruction boundaries.
slot = 0x64E6C20
expected = {
    0x2913D41: (0x2913750, 128),
    0x2C42A2F: (0x2C425D0, 392),
    0x2F185E9: (0x2F18430, 24),
    0x50D3B14: (0x50D3530, 128),
    0x50D4524: (0x50D3F40, 128),
    0x55A2EBF: (0x55A2A50, 368),
    0x55A3D8F: (0x55A3920, 368),
}
text, = [s for s in n.sections if s["name"] == ".text"]
body = n.read(text["address"], text["size"], ".text")
found = []
pos = body.find(b"\xff\x15")
while 0 <= pos <= len(body) - 6:
    va = text["address"] + pos
    if va + 6 + struct.unpack_from("<i", body, pos+2)[0] == slot:
        found.append(va)
    pos = body.find(b"\xff\x15", pos+1)
require(found == list(expected), "slot references")
for va, (start, offset) in expected.items():
    code = n.instructions(start)
    k, = [j for j, ins in enumerate(code) if ins.address == va and ins.mnemonic == "call"]
    print(f"FDE {start:#x}..{n.frame(start)['end']:#x}")
    def check(step, op):
        i = code[k+step]
        require(i.mnemonic + " " + i.op_str == op, hex(i.address))
        print(f" {i.address:#x} {i.bytes.hex()} {op}")
    check(-3 if start == market["ITEM"] else -2, f"lea rdi, [rsp + {offset:#x}]")
    check(0, f"call qword ptr [rip + {slot-va-6:#x}]")
    if offset == 128:
        check(1, "movzx eax, byte ptr [rsp + 0x88]")
        check(5, "cmp al, 2")
    elif start == market["ITEM"]:
        check(1, "mov ecx, dword ptr [rsp + 0x20]")
        check(4, "cmp cl, 3")
        check(6, "cmovne edx, dword ptr [rsp + 0x28]")
        check(7, "mov rsi, qword ptr [rsp + 0x2c]")
    else:
        check(2, f"movzx r15d, byte ptr [rsp + {offset+8:#x}]")
        check(3, "cmp r15b, 3")
        skip = code[k+4].operands[0].imm
        check(4, f"je {skip:#x}")
        require(code[k+8].address < skip < n.frame(start)["end"], "skip payload")
        check(5, f"movsd xmm0, qword ptr [rsp + {offset:#x}]")
        check(7, f"mov r13d, dword ptr [rsp + {offset+16:#x}]")
        check(8, f"mov rbx, qword ptr [rsp + {offset+20:#x}]")
        check(11, "cmp r15b, 2")
        check(17, "ucomisd xmm0, qword ptr [rsp + 0xa0]")
        check(24, "test r13d, r13d")

producer = {i.address: i for i in n.instructions(0x449D7F0)}
for addr, literal, raw in [(0x449D82D, 0x4592B0, struct.pack("<d", 1.0)),
                           (0x449D86A, 0x4577C0, struct.pack("<d", 5.0) + bytes(8)),
                           (0x449D85F, 0x4577D0, bytes(16))]:
    ins = producer[addr]
    require(ins.address + ins.size + ins.disp == literal and ins.operands[1].size == len(raw)
            and n.read(literal, len(raw), ".rodata") == raw, "default pool")
    print(f"{addr:#x} {ins.bytes.hex()} -> {literal:#x} {raw.hex()}")
