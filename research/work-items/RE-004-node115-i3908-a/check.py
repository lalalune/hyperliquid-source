"""Offline differential of one quote candidate, including #115 decimal scaling."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import x86_115 as x

image = x.load_image()
S = 1 << 63
M = 2*S - 1
sp = x.STACK_TOP - 0x400
house = x.HEAP_BASE
meta, user, out, base = (house + n for n in (0x900, 0x1100, 0x1200, 0x2000))
account = bytes(range(20))
slots = {0x64e5078: 0x446bdd0, 0x64e64a0: 0x3bf4fa0, 0x64dfaf8: 0x63efec0}
for slot, target in slots.items():
    assert image.relative()[slot] == target


def divide(m):
    r = m.regs
    assert not r[x.RCX]
    q = (r[x.RDI] + (r[x.RSI] << 64)) // r[x.RDX]
    r[x.RAX], r[x.RDX] = q & M, q >> 64
    m.keep_rdx = True


def observe(case, patch=None):
    numerator, diff, price, sent, amount, fit, rows = case
    m = x.Machine(image, patch)
    mem = m.memory
    mem.reset(0x5000)
    mem.statics.update(slots)
    m.real = {0x4217e60}
    m.calls[0x2c94f00] = lambda m: None
    need = "-"
    probes = []

    def spot(m):
        nonlocal need
        r = m.regs
        assert mem.bytes_at(r[x.RSI], 20) == account
        need = f"{r[x.RDX]}/{r[x.RCX]}"
        r[x.RAX] = fit

    def capacity(m):
        r = m.regs
        assert mem.bytes_at(r[x.RSI], 20) == account
        i, rem = divmod(r[x.RDI] - base, 0x510)
        assert not rem and 0 <= i < len(rows)
        probes.append(f"/{i}")
        r[x.RAX] = rows[i][3]

    m.slots.update({0x446bdd0: capacity, 0x3bf4fa0: spot, 0x63efec0: divide})
    for reg, val in ((x.RSP, sp), (x.RBP, 1), (x.RAX, price),
                     (x.R12, user), (x.R14, out)):
        m.regs[reg] = val
    mem.put_bytes(user, account)
    for off, value in [(0x88, numerator), (0x50, meta), (0x150, sent),
                       (0x90, amount), (0x58, house+0x100), (0x10, house), (0x28, out)]:
        mem.write(sp+off, 8, value)
    mem.write(sp+7, 1, 1)
    mem.write(sp+0x1c, 1, 0)
    mem.write(meta+0x20, 8, meta+0x100)
    mem.write(meta+0x28, 8, 2)
    mem.put_bytes(meta+0x100+0x158+0x48, bytes([2, 2+diff]))
    mem.write(house+0x7c8, 8, base)
    mem.write(house+0x7d0, 8, len(rows))
    for i, (form, key, token, _) in enumerate(rows):
        for off, val in [(0x378, form), (0x50, key), (0x58, token)]:
            mem.write(base+i*0x510+off, 8, val)

    pc = 0x2bfca8c
    for _ in range(2000):
        if pc in (0x2bfcc00, 0x2bfcccf, 0x2bfcd79, 0x2bfcd01):
            break
        pc = m.step(x.decode(m.read_code, pc))
    else:
        raise AssertionError("step limit")
    if pc == 0x2bfcc00:
        assert mem.read(out, 2) == 0xa5a5
        result = "continue"
    else:
        result = f"{mem.read(out, 2):x}"
        if pc != 0x2bfcd01:
            assert mem.read(out+9, 1) == 1 and mem.read(out+40, 1) == 0
            result += f"/{mem.read(out+8, 1)}"
            for off in range(16, 40 if pc == 0x2bfcccf else 32, 8):
                result += f"/{mem.read(out+off, 8)}"
    return f"{need} [{''.join(probes)}] {result}"


cases = {}
for n in (0, 1, 99, 100, 101, 199, 200, 201, S-1, S, M-15, M):
    cutoff = (n+99)//100
    for limit in sorted({max(0, cutoff-1), cutoff, cutoff+1}):
        cases[f"{n}@{limit}"] = (n, 0, 1, 2, M, 0, [(S, 71, 1, limit)])
mixed = [(S+1, 3, 1, M), (S, 4, S+1, M), (S, 5, 1, 1),
         (S, S+7, 1, 2), (S, 9, 1, M)]
cases.update({
    "empty": (101, 0, 1, 2, 0, 0, []),
    "mixed": (101, 0, 1, 1, 900, 0, mixed),
    "spot": (101, 0, 1, 1, 900, 1, mixed),
    "sum-max": (101, 0, 1, 1, M-101, 0, mixed),
    "sum-over": (101, 0, 1, 1, M-100, 1, mixed),
    "scale-over": (M, 1, 1, 2, 0, 1, mixed),
    "wide": (M, 19, 10**19, 2, 0, 0, mixed),
    "floor": (1009, 2, 1000, 2, 0, 0, mixed),
    "high-limit": (101, 0, 1, 2, 0, 0, [(S, 42, 1, S)]),
})


def line(case):
    return " ".join(map(str, [*case[:-1], *(v for row in case[-1] for v in row)]))


data = "".join(line(c)+"\n" for c in cases.values())
rust = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
print(x.SHA256, "case: hold-token/need [capacity indices] tag/kind/key/amount[/units]")
for (name, case), got in zip(cases.items(), rust, strict=True):
    actual = observe(case)
    print(name, actual)
    assert actual == got, (name, got, actual)
print(len(cases), "Rust matches")
for name, addr, old, new in [
    ("mixed", 0x2bfcbf6, 0x72, 0x76),
    ("mixed", 0x2bfcbc1, 0x75, 0x74),
    ("high-limit", 0x2bfcbf6, 0x72, 0x7c),
    ("101@1", 0x2bfcb5c, 0x97, 0x96),
]:
    assert image.blob[image.offset(addr)] == old
    changed = observe(cases[name], {addr: new})
    assert changed != rust[list(cases).index(name)]
    print(f"rejected {addr:x} {old:02x}->{new:02x}", name, changed)
