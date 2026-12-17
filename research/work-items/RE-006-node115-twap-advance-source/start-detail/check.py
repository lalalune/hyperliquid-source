"""Read static owner, resolver constants and call edges. Never load executable code."""
from pathlib import Path
import json
import math
import random
import runpy
import struct
import subprocess
import sys

here = Path(__file__).resolve().parent
c = runpy.run_path(str(here.parent / "start-tracker/check.py"))["c"]
get, digest = c["get"], c["digest"]
base = 0x5182b60
end = 0x5183012
for slot, addr, label in [(0x64e1890, 0x63efe40, "round"),
                          (0x64df830, 0x1680c10, "unwrap_failed"),
                          (0x64df848, 0x1681e40, "sub_overflow")]:
    c["relative"](slot, addr)
    c["registered"](addr, label)
for addr, stop in [(base, end), (0x63efe40, 0x63efeb1)]:
    for i in c["decode"](addr, stop-addr):
        print(hex(i.address), i.bytes.hex(), ((i.mnemonic+" "+i.op_str).rstrip()))

facts = {
    0x5182b7e: "movzx eax, byte ptr [rsi + 0x22]",
    0x5182bb7: "movabs rcx, 0x346dc5d63886594b",
    0x5182bca: "shr r12, 0xb",
    0x5182bce: "mov rax, qword ptr [r8 + 0x50]",
    0x5182bda: "jne 0x5182cd3",
    0x5182bef: "imul rax, rdx, 0x2710",
    0x5182c00: "jae 0x5182d03",
    0x5182c0a: "shl r13, 5",
    0x5182c0e: "mov rdi, qword ptr [rax + r13 + 0x10]",
    0x5182c94: "movzx eax, byte ptr [rax + r13 + 0x1d]",
    0x5182cd3: "or rbp, rsi",
    0x5182cd6: "jne 0x5182d0e",
    0x5182d0c: "je 0x5182cd8",
    0x5182df8: "je 0x5182e9b",
    0x5182e14: "jne 0x5182fb5",
    0x5182e21: "je 0x5182fc4",
    0x5182e35: "cmp rax, 7",
    0x5182e39: "jae 0x5182fd3",
    0x5182e3f: "mov ecx, 6",
    0x5182f13: "movabs rdx, 0x45e7b272f608771",
    0x5182f66: "mov qword ptr [rbx + 0x50], rdx",
    0x5182f7f: "mov byte ptr [rbx + 0x30], 2",
}
refs = {0x5182ca6: 0x91b7c0, 0x5182d81: 0x91b7c0, 0x5182e6a: 0x91b7c0,
        0x5182d99: 0x459a60, 0x5182da5: 0x64e1890, 0x5182dde: 0x459090,
        0x5182f07: 0x4599a0, 0x5182d22: 0x64df830, 0x5182fcb: 0x64df830,
        0x5182fda: 0x64df848, 0x5182c5c: 0x64df508}


def check(body):
    rows = {i.address: i for i in c["md"].disasm(body, base)}
    for va, text in facts.items():
        i = rows[va]
        assert i.mnemonic+" "+i.op_str == text, (hex(va), i.op_str)
    for va, dest in refs.items():
        i = rows[va]
        assert va+i.size+i.disp == dest
    return rows


body = get(base, end-base)
rows = check(body)
for va in [*facts, *refs]:
    bad = bytearray(body)
    bad[va-base+rows[va].size-1] ^= 1
    try:
        check(bad)
    except (AssertionError, KeyError):
        print("rejected", hex(va))
    else:
        raise AssertionError(hex(va))

table = get(0x91b7c0, 2048)
scale = struct.unpack("<256d", table)
assert scale[0] == 1 and all(a*10 == b for a,b in zip(scale,scale[1:]))
print("scale", digest(table), "different from directly rounded powers",
      sum(x != float(10**i) for i,x in enumerate(scale)))
for va, expected in [(0x459a60,1000.), (0x4599a0,1e6), (0x459090,2.**64),
                     (0x450e60,math.nextafter(0.5,0.)), (0x4559c0,-0.)]:
    assert get(va,8) == struct.pack("<d",expected)
    print(hex(va),get(va,8).hex(),expected)


def bits(x):
    return int.from_bytes(struct.pack("<d", x), "little")


def minutes(x):
    y = x*1000.
    if not math.isfinite(y) or y <= 0:
        return 0
    v = min(int(y+math.nextafter(0.5,0.)),2**64-1)
    return ((v >> 5)*0x45e7b272f608771) >> 69


rng = random.Random(3915)
data = []
for dec, divisor in enumerate(scale):
    for x in [59.999499999,59.9995,59.999501,119.9995,0.,-60.,1e300,1e308,
              math.nan,math.inf,-math.inf,2.**64/1000.]+[rng.random()*1e10 for _ in range(20)]:
        total, filled, value = [rng.getrandbits(64) for _ in range(3)]
        if x == 0:
            total, filled, value = 0, 2**64-1, 2**53+1
        price = rng.getrandbits(64) if dec <= 6 else 0
        data.append(" ".join(map(str,[dec,total,price,bits(x),filled,value,
                    bits(total/divisor),bits(price/scale[6-dec] if price else 0.),
                    minutes(x),bits(filled/divisor),bits(value/1e6)])))
payload = ("\n".join(data)+"\n").encode()
print("fixtures",len(data),digest(payload),flush=True)
subprocess.run([sys.argv[1]],input=payload,check=True)
print(json.dumps(dict(start=base,end=end,size=len(body),instructions=len(rows),
                      sha256=digest(body),target_sha256=digest(c["data"]),
                      controls=len(facts)+len(refs),fixtures=len(data))))
