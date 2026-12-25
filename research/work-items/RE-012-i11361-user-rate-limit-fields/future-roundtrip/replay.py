# SPDX-License-Identifier: MIT
"""Static #115 request-21 poll chain with a synthetic closure result."""
import platform
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools"))
import x86_115 as x

image = x.load_image()
relative = image.relative()
print("RE-012 #11361 Linux x86-64 #115", x.SHA256)
print("Python", platform.python_version(), "Capstone", capstone.__version__)
for start in (0x29738e0, 0x297c880, 0x297d690, 0x2978dd0, 0x29b39f0, 0x2a3bf20):
    print("FDE %#x..%#x" % image.exact_fde(start))

slots = (0x6443448, 0x6442998, 0x6442980, 0x64df480, 0x64df4a0)
for slot in slots:
    print("R_X86_64_RELATIVE %#x -> %#x" % (slot, relative[slot]))


def check(ok, what):
    if not ok:
        raise ValueError(what)


def trace(user, payload, patches=None):
    m = x.Machine(image, patches)
    mem, r = m.memory, m.regs
    mem.statics.update({s: relative[s] for s in slots})
    request, out, handle, state, outer, inner = [x.HEAP_BASE + i * 4096 for i in range(6)]
    mem.put_bytes(request+8, user)
    mem.write(handle, 8, state)
    mem.write(state+0x160, 1, 0)
    r[x.RSP] = x.STACK_TOP - 0x1000
    r[x.RBX], r[x.R14], r[x.RDI] = request, out, handle
    allocations = iter([(64, outer), (48, inner)])
    events = []

    def allocate(cpu):
        size, ptr = next(allocations)
        check(r[x.RDI] == size, "allocation size")
        r[x.RAX] = ptr

    def closure(cpu):
        arg = r[x.RSI]
        check(mem.read(arg, 8) == state + 16, "state pointer")
        check(mem.bytes_at(arg + 16, 20) == user, "user bytes")
        mem.put_bytes(r[x.RDI], payload)
        events.append("closure")

    m.real = {0x297c880, 0x297d690, 0x2978dd0, 0x29b39f0}
    m.slots[relative[0x64df480]] = allocate
    for s in (0x6442980, 0x64df4a0):
        m.slots[relative[s]] = lambda cpu: events.append("cleanup")
    m.calls[0x29e1c90] = lambda cpu: events.append("release")
    m.calls[0x2a3bf20] = closure
    pc, path = 0x2976385, []
    while pc != 0x2975c1f:
        check(len(path) < 400, "path bound")
        path.append(pc)
        row = x.decode(m.read_code, pc)
        pc = m.step(row)
    check(events == ["closure", "cleanup", "cleanup", "release"], "events")
    check(mem.read(inner+44, 1) == mem.read(outer+61, 1) == 1, "poll states")
    check(mem.read(out, 8) == 24, "response tag")
    check(mem.bytes_at(out+8, 32) == payload, "reply bytes")
    return path


user = bytes(range(20))
payload = bytes(range(32, 64))
path = trace(user, payload)
print("user", user.hex(), "tag 24 payload", payload.hex())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for pc in path:
    off = image.offset(pc)
    i = next(md.disasm(image.blob[off:off+16], pc, count=1))
    print(("%#x %s %s %s" % (pc, i.bytes.hex(), i.mnemonic, i.op_str)).rstrip())

for pattern in (0, 255):
    check(trace(bytes([pattern])*20, bytes([pattern])*32) == path, "boundary path")
print("PASS 3/3 sentinel, zero and all-ones pairs", len(path), "instructions per trace")
for pc, before, after, label in (
    (0x297638a, 0x18, 0x14, "user bytes"),
    (0x2978e4c, 0x58, 0x48, "reply bytes"),
    (0x2974b15, 24, 23, "response tag"),
    (0x2974b0b, 255, 0, "reply bytes"),
):
    check(image.blob[image.offset(pc)] == before, "control site")
    try:
        trace(user, payload, {pc: after})
    except ValueError as e:
        check(str(e) == label, "unexpected control failure")
        print("REJECT %#x %02x->%02x" % (pc, before, after), label)
    else:
        raise ValueError("control escaped")

# Keeping an extra low bit is redundant when the low byte is ORed back.
check(trace(user, payload, {0x2974b0a: 1}) == path, "redundant mask")
print("ACCEPT 0x2974b0a 00->01 redundant mask")
