"""Static ELF comparison using the adjacent integer packet's digest and FDE reader."""
import runpy
import sys
from pathlib import Path

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "wide-integer-rates/replay.py"))
require = api["require"]
image = api["image"]
binary = Path(sys.argv[1])
bodies = api["capture"]([
    0x36a5540, 0x43099f0, 0x5c44210, 0x5c43a20, 0x5c422e0, 0x5c42460,
    0x5c42b60, 0x5c42640, 0x5c42330, 0x5c42410, 0x5c42710, 0x5c429f0,
    0x5c43c00, 0x5c43a00, 0x5c436e0, 0x5c43730, 0x5c42ce0, 0x5c42db0,
    0x5c42f90, 0x5c42ea0, 0x5c44b40, 0x63efe40, 0x63efec0, 0x63f0080,
    0x63f00d0, 0x63f0160,
], {
    0x5c4427d: "call 0x5c422e0", 0x5c43a9d: "call 0x5c42460",
    0x5c42304: "call 0x5c42710", 0x5c42483: "jmp 0x5c429f0",
    0x5c42bc7: "call 0x5c42330", 0x5c426a5: "jmp 0x5c42410",
    0x5c4234f: "jmp 0x5c42710", 0x5c4242f: "jmp 0x5c429f0",
    0x5c4277b: "cmp dl, 0x1b", 0x5c4277e: "ja 0x5c42807",
    0x5c42a5b: "cmp dl, 0x1b", 0x5c42807: "mov dword ptr [rdi], 3",
    0x5c43c00: "cmp r9b, 0x5f", 0x5c43a00: "cmp r9b, 0x5f",
    0x5c43700: "jmp 0x5c42710", 0x5c43750: "jmp 0x5c429f0",
    0x5c4283c: "call 0x5c42f90", 0x5c42b2e: "call 0x5c42ea0",
    0x5c42da5: "call 0x5c42f90", 0x5c42e8f: "call 0x5c42ea0",
    0x5c42fc0: "shr rax, 0x20", 0x5c42fc4: "jne 0x5c4300c",
    0x5c42fcf: "cmp r9b, 0x1b", 0x5c42fd3: "je 0x5c4300c",
    0x5c42ee3: "cmp r9b, 0x1b", 0x5c42f4b: "shl r8d, 0x1f",
    0x5c4300c: "mov dword ptr [rdi], 3", 0x5c4302f: "mov dword ptr [rdi], 6",
    0x5c44d12: "sbb rbp, rsi", 0x5c44d22: "call r13", 0x5c44d4f: "call r13",
    0x5c44d3d: "divsd xmm1, xmm0", 0x5c44d83: "addsd xmm2, xmm0",
    0x5c44daf: "mulsd xmm0, xmm1", 0x5c44db9: "divsd xmm0, qword ptr [rsp + 0x18]",
    0x63f00a0: "mulsd xmm1, xmm1", 0x63f00a8: "mulsd xmm0, xmm1",
    0x63efe58: "addsd xmm0, xmm1", 0x63efe6e: "cmp edx, 0x432",
}, {
    0x36a5567: 0x43099f0, 0x36a559b: 0x5c44b40, 0x4309a0f: 0x5c44210,
    0x5c44cea: 0x63efec0, 0x5c44d31: 0x63f00d0, 0x5c44d99: 0x63f0080,
    0x5c44db3: 0x63efe40,
})
api["compare"](binary, bodies, {"__udivti3": 0x63efec0, "__floatuntidf": 0x63f00d0,
                                "__floattidf": 0x63f0160})
for addr, dest, bits in [
    (0x5c44d15, 0x64e1888, None), (0x5c44d8d, 0x4593e8, 0x4024000000000000),
    (0x63f0095, 0x4592b0, 0x3ff0000000000000), (0x63efe50, 0x450e60, 0x3fdfffffffffffff),
    (0x5c44dc6, 0x4559c0, 1 << 63),
]:
    i = next(api["decoder"].disasm(image.get(addr, 15), addr))
    api["show"](i)
    require(addr + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True) == dest, "rip")
    if bits is None:
        require(image.relocs()[dest][:2] == (8, 0x63f0160), "r13")
        print("r13 RELATIVE", hex(dest), hex(0x63f0160))
    else:
        raw = image.get(dest, 8)
        print(hex(dest), raw.hex())
        require(int.from_bytes(raw, "little") == bits, "literal")
