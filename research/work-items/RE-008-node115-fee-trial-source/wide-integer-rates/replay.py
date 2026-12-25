"""Static fee-trial decimal branch evidence. Run at repository root."""
import hashlib
import runpy
from pathlib import Path

import capstone

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(data).hexdigest() != pin:
    raise ValueError("node #115 digest")
print("RE-004 #3913 node115", pin, "Capstone", capstone.__version__)
elf = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = elf["Image"](data)
_, frames = elf["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
import subprocess
import sys

def require(ok, message):
    if not ok:
        raise ValueError(message)

def decode(img, va, size):
    code = img.get(va, size)
    rows = list(decoder.disasm(code, va))
    require(sum(i.size for i in rows) == size, hex(va))
    return code, rows

def slot(i):
    require(i.bytes[:2] == b"\xff\x15", hex(i.address))
    return i.address + 6 + int.from_bytes(i.bytes[2:], "little", signed=True)

def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def capture(roots, checks, links):
    rel = image.relocs()
    ins = {}
    bodies = {}
    for va in roots:
        end, = [f["end"] for f in frames if f["start"] == va]
        code, rows = decode(image, va, end-va)
        print("FDE", hex(va), hex(end), hashlib.sha256(code).hexdigest(), code.hex())
        bodies[va] = code
        for i in rows:
            ins[i.address] = i
            if i.address in checks or i.address in links:
                show(i)
    for va, dest in links.items():
        addr = slot(ins[va])
        require(rel[addr][:2] == (8, dest), hex(va))
        print("RELATIVE", hex(addr), hex(dest))
    for va, expected in checks.items():
        def match(code):
            return any(i.size == len(code) and f"{i.mnemonic} {i.op_str}" == expected
                       for i in decoder.disasm(code, va))
        code = bytearray(ins[va].bytes)
        require(match(code), (hex(va), expected))
        code[-1] ^= 1
        require(not match(code), hex(va))
        print("rejected", hex(va), code.hex())
    return bodies

def compare(binary, bodies, helpers):
    src = elf["Image"](binary.read_bytes())
    symbols = subprocess.check_output(["nm", "-S", str(binary)], text=True).splitlines()
    def symbol(name):
        line, = [s for s in symbols if name in s.split()[-1]]
        return tuple(int(x, 16) for x in line.split()[:2])
    _, rows = decode(src, *symbol("node115_fee_trial12rate_decimal"))
    rel = src.relocs()
    for name, target in helpers.items():
        va, size = symbol(name)
        code = src.get(va, size)
        print(name, hex(va), size, hashlib.sha256(code).hexdigest(), code.hex())
        require(code == bodies[target], "full body differs")
        calls = [i for i in rows if i.bytes[:2] == b"\xff\x15" and
                 rel.get(slot(i), ())[:2] == (8, va)]
        require(calls, "missing compiled call " + name)
        for i in calls:
            show(i)
            print("source RELATIVE", hex(slot(i)), hex(va))
        require(all(code[:j] + bytes([v ^ 1]) + code[j+1:] != bodies[target]
                    for j, v in enumerate(code)), "mutation")
        print("raw equal, no masks, one rejected mutation per byte", size)

if __name__ == "__main__":
    bodies = capture([
        0x36a5540, 0x43099f0, 0x5c44210, 0x5c43a20, 0x5c42b60, 0x5c42640,
        0x5c43b20, 0x5c43c20, 0x5c438c0, 0x5c43790, 0x5c42ce0, 0x5c42db0,
        0x5c44b40, 0x63f0160,
    ], {
        0x36a5551: "cmp rdx, 0x65", 0x4309a19: "cmp ebp, 6",
        0x5c44214: "cmp rdx, 0x12", 0x5c44218: "jae 0x5c4424a",
        0x5c44267: "call 0x5c42b60", 0x5c442a9: "call 0x5c43a20",
        0x5c43a60: "call 0x5c42640", 0x5c43a88: "call 0x5c42b60",
        0x5c42b72: "movabs r11, 0x1999999999999899",
        0x5c42655: "movabs r11, 0x1999999999999899",
        0x5c42c14: "call 0x5c42ce0", 0x5c426ee: "jmp 0x5c42db0",
        0x5c42d0a: "adc r10, rdx", 0x5c42d14: "jne 0x5c42d71",
        0x5c42de4: "jne 0x5c42e5b", 0x5c42e41: "shl edx, 0x1f",
        0x5c42d38: "cmp eax, 0x5f", 0x5c42e08: "cmp eax, 0x5f",
        0x5c438dc: "jmp 0x5c42b60", 0x5c437ac: "jmp 0x5c42640",
        0x5c44b61: "je 0x5c44b7a",
    }, {0x36a5567: 0x43099f0, 0x36a559b: 0x5c44b40,
        0x4309a0f: 0x5c44210, 0x5c44b97: 0x63f0160})
    compare(Path(sys.argv[1]), bodies, {"__floattidf": 0x63f0160})
