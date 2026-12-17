"""Static vote drift bindings and boundary oracle for #115."""
from pathlib import Path
import re
import runpy
from struct import pack, unpack

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
r["record"](
    [(0x2e07a00, 0x2e08745), (0x2e32e60, 0x2e332cd),
     (0x1567ba0, 0x1567c0e), (0x162a290, 0x162a42b)],
    [(0x2e07eeb, 0x2e07f4e), (0x2e32e60, 0x2e32e77),
     (0x2e33180, 0x2e3319b), (0x2e082f0, 0x2e084aa),
     (0x2e0851b, 0x2e0852a), (0x2e0856f, 0x2e0859d),
     (0x1567ba0, 0x1567c0e), (0x162a290, 0x162a42b)],
    {0x2e082fb: ("call", "0x2e32e60"),
     0x2e0846a: ("lea", "rdi, [rsp + 0x390]"),
     0x2e08496: ("call", "qword ptr [rip + 0x36d8ddc]"),
     0x2e0849c: ("ucomisd", "xmm0, qword ptr [rip - 0x29aef8c]"),
     0x2e084a4: ("ja", "0x2e0856f"),
     0x1567ba1: ("call", "qword ptr [rip + 0x4f79419]"),
     0x1567c04: ("andpd", "xmm0, xmmword ptr [rip - 0x1117a8c]")},
    [(0x2e082fb, 1), (0x2e0846a, 4), (0x2e08496, 2), (0x2e0849c, 4),
     (0x2e084a4, 1), (0x1567ba1, 2), (0x1567c04, 4)])
for slot, binding in [(0x64df508, "memcpy@"), (0x64e1278, "1567ba0"), (0x64e0fc0, "162a290")]:
    print(next(row for row in r["relocs"].splitlines()
               if row.startswith(f"{slot:016x} ") and binding in row))

va, off = (int(x, 16) for x in re.search(
    r"\.rodata +PROGBITS +(\w+) +(\w+)", r["headers"]).groups())


def word(addr):
    raw = r["data"][addr-va+off:addr-va+off+8]
    print(hex(addr), raw.hex())
    return raw


scale, = unpack("<d", word(0x458d50))
mask, = unpack("<Q", word(0x450180))
limit, = unpack("<d", word(0x459518))
assert (scale, mask, limit) == (1e9, 2**63-1, 3.5)
for sign in (-1, 1):
    for ns in (3499999999, 3500000000, 3500000001):
        seconds, fraction = divmod(sign * ns, int(scale))
        if seconds < 0 and fraction > 0:
            seconds += 1
            fraction -= int(scale)
        bits, = unpack("<Q", pack("<d", seconds + fraction / scale))
        value, = unpack("<d", pack("<Q", bits & mask))
        print(sign * ns, value.hex(), "reject", value > limit)
        assert (value > limit) == (ns > 3500000000)
