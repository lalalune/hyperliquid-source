"""Static evidence and reduced rational model for negative binary exponents."""
import contextlib
import io
from pathlib import Path
import runpy

root = Path(__file__).resolve().parents[1]
a = runpy.run_path(str(root / "wide-integer-rates/replay.py"))
with contextlib.redirect_stdout(io.StringIO()):
    convert = runpy.run_path(str(root / "fractional-rates/oracle.py"))["convert"]

a["capture"]([0x43099f0, 0x5c43c60, 0x5c44b40], {
    0x4309aa4: "je 0x4309ac8", 0x4309ab6: "or ecx, 0x100000",
    0x4309ac0: "add edx, 0xfffffbcd", 0x4309ae1: "mov edx, 0xfffffbce",
    0x4309af8: "mov r8d, 1", 0x4309afe: "mov r9d, 1",
    0x4309b04: "call 0x5c43c60", 0x5c43c73: "js 0x5c43d22",
    0x5c43d5a: "test dl, 1", 0x5c43d5d: "jne 0x5c43d70",
    0x5c43d72: "lea r15, [rbx + rbx*4]", 0x5c43d95: "add rbx, r14",
    0x5c43d9b: "shr r14, 0x20", 0x5c43d9f: "je 0x5c43d40",
    0x5c43da1: "inc r10d", 0x5c43db8: "shrd edx, ebp, 1",
    0x5c43e31: "cmp r10d, -0x1d", 0x5c43e5e: "add r10d, 0x1c",
    0x5c43e67: "movabs r13, 0x199999999999999a", 0x5c43ee2: "jb 0x5c43f24",
    0x5c43ef4: "cmp rcx, 5", 0x5c43ef8: "jb 0x5c43e80",
    0x5c43efa: "inc r11d", 0x5c43f24: "xor r10d, r10d",
    0x5c43f29: "mov r10d, 0xffffffe4", 0x5c43f48: "test r9b, r9b",
    0x5c43f51: "test r8b, r8b", 0x5c43fa2: "cmp r14d, 0x100000",
    0x5c43fa9: "jb 0x5c44131", 0x5c44008: "cmp rdx, 4",
    0x5c4400c: "jbe 0x5c43f90", 0x5c4400e: "inc r8d",
    0x5c44187: "imul r9, rbx", 0x5c4418b: "ror r9, 1",
    0x5c44191: "ja 0x5c441ac", 0x5c441a7: "jne 0x5c44160",
    0x5c441af: "shl r10d, 0x10", 0x5c441bd: "shl edx, 0x1f",
    0x5c44b61: "je 0x5c44b7a",
}, {0x4309a48: 0x16876b0, 0x5c44b97: 0x63f0160, 0x5c44db3: 0x63efe40})

def reference(x):
    n, den = abs(x).as_integer_ratio()
    scale = 0
    while den > 1:
        den >>= 1
        if n % 2 and n <= ((1 << 96)-1)//5:
            n *= 5
            scale += 1
        else:
            n //= 2
    while scale > 28 or (scale and n >= 2**52):
        n, digit = divmod(n, 10)
        if not n:
            return 0, 0
        n += digit >= 5
        scale -= 1
    while scale and n % 10 == 0:
        scale -= 1
        n //= 10
    return n, scale

for text in ["1e-3","-1e-3","1e-28","9e-29","9.9e-29","1.01e-28","5e-324",
             "-2.2250738585072014e-308","1.2345678901234567e-1",
             "3.141592653589793e0","4.5035996273704955e15","-1.25e-1",
             "1.2345678901234567e-13","1.5555555555555555e-15",
             "0.12345678901234567890123456789","1.0000000000000002e0"]:
    x = float(text)
    n, scale = reference(x)
    bits = int(convert(n, scale),16) | (int(x < 0 and n != 0)<<63)
    print(text, n, scale, hex(bits))

import struct
import sys
if len(sys.argv) == 2:
    with open(sys.argv[1], "w") as out:
        for biased in range(1075):
            for fraction in (1, 0x5555555555555, 0xaaaaaaaaaaaaa, 0xfffffffffffff):
                for sign in range(2):
                    raw = (sign << 63) | (biased << 52) | fraction
                    x, = struct.unpack(">d", raw.to_bytes(8, "big"))
                    if x.is_integer():
                        continue
                    text = format(x, ".17e")
                    a["require"](float(text) == x, "round trip")
                    n, scale = reference(x)
                    bits = int(convert(n, scale), 16) | (int(x < 0 and n != 0) << 63)
                    print(text, format(bits, "016x"), file=out)
