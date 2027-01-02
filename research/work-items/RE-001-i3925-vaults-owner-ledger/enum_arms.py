"""Static check: the msgpack writer 0x4d8ead0 of FActionSuccess, its 15 inline variant labels and the field writers they call (node 115)."""
import re
import runpy
from pathlib import Path


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


v = runpy.run_path(str(Path(__file__).resolve().parent / "verify.py"))
SIZE = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}


def arms(start):
    ins = list(v["CS"].disasm_lite(v["read"](start, v["extents"][start] - start), start))
    out = []
    for k, (pc, n, op, arg) in enumerate(ins):
        m = re.match(r"byte ptr \[(r\w+) \+ (r\w+)\], (0x[0-9a-f]+)$", arg)
        if op != "mov" or not m or not 0xa0 <= int(m[3], 16) <= 0xbf:
            continue
        size, buf, regs, j = int(m[3], 16) - 0xa0, bytearray(48), {}, max(k - 12, 0)
        while j < len(ins) and (j <= k or ins[j][2] != "call"):
            p2, n2, o2, a2 = ins[j]
            r = re.match(r"(\w+), (0x[0-9a-f]+|\d+)$", a2)
            if o2 in ("mov", "movabs") and r:
                regs[r[1]] = int(r[2], 0)
            r = re.match(r"(xmm\d+), xmmword ptr \[rip ([+-]) (0x[0-9a-f]+)\]$", a2)
            if o2 in ("movups", "movaps") and r:
                regs[r[1]] = int.from_bytes(v["read"](p2 + n2 + (1 if r[2] == "+" else -1) * int(r[3], 16), 16), "little")
            mm = re.match(r"(byte|word|dword|qword|xmmword) ptr \[%s \+ %s(?: \+ (\d+|0x[0-9a-f]+))?\], (\w+)$" % (m[1], m[2]), a2)
            if j > k and o2 in ("mov", "movups") and mm:
                val = int(mm[3], 0) if mm[3][0].isdigit() else regs.get(mm[3])
                off, w = int(mm[2], 0) if mm[2] else 0, SIZE[mm[1]]
                if val is not None:
                    buf[off:off + w] = (val & ((1 << 8 * w) - 1)).to_bytes(w, "little")
            j += 1
        out.append((pc, bytes(buf[:size]).decode(), ins[j][3]))
    return out


got = arms(0x4d8ead0)
for pc, label, callee in got:
    print(hex(pc), label, "->", callee)
labels = {label: callee for pc, label, callee in got}
assert len(got) == 15 and len(labels) == 15
assert labels["delayed"] == "0x4e0c590" and labels["setGlobal"] == "0x4e0e2d0" and labels["liquidation"] == "0x4e0eeb0"
assert {"createVault", "createSubAccount", "order", "cancel", "governanceProposal"} <= set(labels)
env = [op + " " + arg for pc, n, op, arg in v["CS"].disasm_lite(v["read"](0x5922bd0, 0x5922e00 - 0x5922bd0), 0x5922bd0)]
want = {"status": ["dword ptr [rdi + rsi], 0x74617473", "word ptr [rdi + rsi + 4], 0x7375"],
        "ok": ["word ptr [rdi + rsi], 0x6b6f"], "err": ["word ptr [rdi + rsi], 0x7265", "byte ptr [rdi + rsi + 2], 0x72"],
        "response": ["movabs rax, 0x65736e6f70736572"]}
for key, parts in want.items():
    assert _strict_all(any(t.endswith(w) for t in env) for w in parts), key
print("0x5922bd0 writes inline keys", sorted(want))
assert 0x4d8ead0 in v["facts"](0x5922bd0)[0]
print("result: 0x4d8ead0 is the msgpack writer of the 15-label success enum under the status/response envelope 0x5922bd0")
