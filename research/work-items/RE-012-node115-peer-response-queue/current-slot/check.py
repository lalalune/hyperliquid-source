"""Static slot writes and post-release branch. No node execution."""
import sys
import subprocess
from pathlib import Path
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "draw"))
from check import frame, decode, controls, image, node

frame(0x2cc1120, 0x2cc971b)
frame(0x2cc9a70, 0x2cc9b95)
ops = decode([(0x2cc4e3f, 0x2cc501d), (0x2cc62b8, 0x2cc6300),
              (0x2cc6c89, 0x2cc6c9e), (0x2cc754f, 0x2cc7572),
              (0x2cc760a, 0x2cc762d), (0x2cc6fb1, 0x2cc6fdc)])
pins = {
    0x2cc4e74: "mov eax, dword ptr [rdx + rcx*4]",
    0x2cc4e77: "mov dword ptr [rbx + 0x108], eax",
    0x2cc4e8b: "add rbx, 0x108",
    0x2cc4f1d: "mov qword ptr [rsp + 0xec0], rbx",
    0x2cc4fed: "mov ebp, dword ptr [rax + 0x108]",
    0x2cc4ff3: "mov rbx, qword ptr [rax + 0xe0]",
    0x2cc5002: "jne 0x2cc760a",
    0x2cc5008: "mov byte ptr [rbx + 0x58], 0",
    0x2cc500c: "mov dword ptr [rbx + 0x59], ebp",
    0x2cc5017: "jne 0x2cc761d",
    0x2cc7618: "jmp 0x2cc5008",
    0x2cc7628: "jmp 0x2cc501d",
    0x2cc62bc: "mov rbx, qword ptr [rax + 0xe0]",
    0x2cc62cb: "jne 0x2cc754f",
    0x2cc62d1: "mov byte ptr [rbx + 0x58], 2",
    0x2cc62dd: "jne 0x2cc7562",
    0x2cc755d: "jmp 0x2cc62d1",
    0x2cc756d: "jmp 0x2cc62e3",
    0x2cc62e7: "cmp byte ptr [rcx + 0x10e], 1",
    0x2cc62ee: "jne 0x2cc6c89",
    0x2cc62f4: "mov eax, dword ptr [rcx + 0x108]",
    0x2cc62fa: "mov dword ptr [rcx + 0x118], eax",
    0x2cc6c89: "movabs rax, 0x4014000000000000",
    0x2cc6c97: "mov qword ptr [r15 + 0x118], rax",
    0x2cc6fb5: "mov rbx, qword ptr [rax + 0xb0]",
}
for a in (0x2cc4ffe, 0x2cc5013, 0x2cc62c7, 0x2cc62d9):
    pins[a] = "lock cmpxchg byte ptr [rbx], cl"
controls(ops, pins, [(a, -1) for a in (0x2cc4fed, 0x2cc5008, 0x2cc500c,
    0x2cc62bc, 0x2cc62d1, 0x2cc62e7, 0x2cc62ee, 0x2cc62fa, 0x2cc6c89)])
rel = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for addr, dest in [(0x2cc4f25, 0x2cc9a70), (0x2cc4f34, 0x449043),
                   (0x2cc7612, 0x64e01f8), (0x2cc7557, 0x64e01f8),
                   (0x2cc7622, 0x64e0f38), (0x2cc7567, 0x64e0f38)]:
    ins = ops[addr]
    assert addr + ins.size + ins.disp == dest
for slot, target in [(0x64e01f8, 0x5bb59d0), (0x64e0f38, 0x5bb5650)]:
    row, = [r for r in rel if r.startswith(f"{slot:016x} ")]
    assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
    print(row)
literal = image[0x449043:0x44905a]
assert literal == b"\x14connecting to peer: \xc0\0"
print(hex(0x449043), literal.hex(), literal)
src = Path("src/node115-peer-queue/current.rs")
print(src, sha256(src.read_bytes()).hexdigest())
