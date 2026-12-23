"""Static #115 fallback branch checks and independent integer boundary sweep."""
from pathlib import Path
import runpy

a = runpy.run_path(str(Path(__file__).resolve().parents[1] / "wide-integer-rates/replay.py"))
a["capture"]([0x36a5540, 0x43099f0, 0x5c43c60, 0x5c44b40, 0x5c42950,
              0x5c42c40, 0x5c43ae0, 0x5c439d0, 0x5c43970], {
    0x5c429c2: "call 0x5c43ae0", 0x5c42cb3: "jmp 0x5c439d0",
    0x5c43aee: "jmp 0x5c43970", 0x5c439de: "jmp 0x5c43970",
    0x5c439ad: "jmp 0x5c45b60",
    0x4309a84: "jge 0x4309b19", 0x4309ab6: "or ecx, 0x100000",
    0x4309ac0: "add edx, 0xfffffbcd", 0x4309acb: "je 0x4309b1f",
    0x4309aeb: "setns cl", 0x4309b04: "call 0x5c43c60",
    0x4309b14: "cmp eax, 1", 0x4309b17: "je 0x4309b47",
    0x4309b19: "mov ax, 0xb0", 0x4309b7f: "mov ax, 0x1a2",
    0x5c43c73: "js 0x5c43d22", 0x5c43cf1: "js 0x5c43ca0",
    0x5c43c8f: "movabs r14, 0x3333333333333334",
    0x5c43cf3: "dec r10d", 0x5c43d07: "shld edx, r15d, 1",
    0x5c43d5a: "test dl, 1", 0x5c43d5f: "inc r10d",
    0x5c43db8: "shrd edx, ebp, 1", 0x5c43e07: "lea rax, [r11 + rax*2]",
    0x5c43e12: "jne 0x5c43f15", 0x5c43f1d: "xor eax, eax",
    0x5c43f1f: "jmp 0x5c441d5", 0x5c441d0: "mov eax, 1",
    0x5c441d5: "mov dword ptr [rdi], eax", 0x5c44b61: "je 0x5c44b7a",
    0x5c44b8f: "cmovns rdi, rax",
}, {0x36a5567: 0x43099f0, 0x4309a48: 0x16876b0, 0x36a559b: 0x5c44b40,
    0x5c44b97: 0x63f0160})
for va, size in [(0x4309b31-0x3eb476d, 8), (0x4309b3c-0x3eb4770, 4)]:
    raw = a["image"].get(va, size)
    a["require"](raw == bytes(size), "zero")
    print(hex(va), raw.hex())

def integral(n, exponent):
    power = exponent
    for _ in range(abs(exponent)):
        if exponent < 0:
            a["require"](n % 2 == 0, "nonintegral")
            n //= 2
            power += 1
        elif n >> 95:
            n //= 5
        else:
            n *= 2
            power -= 1
    while power:
        n *= 10
        if n >> 96:
            return None
        power -= 1
    return n

count = 0
for e in range(-52, 972):
    for sig in [1 << 52, (1 << 52)+1, 3 << 51, (1 << 53)-1]:
        expected = sig << max(e, 0)
        if e < 0:
            expected, rem = divmod(sig, 1 << -e)
            if rem:
                continue
        got = integral(sig, e)
        a["require"](got == (min(expected, (1 << 96)-6) if expected <= 1 << 96 else None), (sig, e))
        count += 1
        if e in (43, 44):
            print(sig, e, got)
print("integer model vs direct bound", count)
