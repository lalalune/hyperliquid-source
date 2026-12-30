"""Observe the owned lookup error across the exchange and dispatcher."""
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
parent = runpy.run_path(str(here.parent/"resume-bytes/check.py"))
ctx, o, src = parent["ctx"], parent["o"], parent["src"]
d, x = ctx["d"], ctx["x"]
cases = list(ctx["inputs"])
for key in [b"\0", b"a:\0X", b"a:"+b"q"*98, b"x"*99, b"x"*100, b"x"*101,
            "é".encode()*50, b"b:"+b"q"*98]:
    for slack in [0, 19]:
        cases.append(struct.pack("<BBB HBB", 3, 1, 1, 0x11a, slack, len(key))+key.ljust(102, b"\0"))

m = d.machine()
expected = bytearray()
misses = 0
for case in cases:
    record = ctx["oracle"](m, case)
    descriptor = bytearray(24)
    if record[28]:
        misses += 1
        descriptor[:] = m.memory.bytes_at(d.out+24, 24)
        size, ptr, length = struct.unpack("<QQQ", descriptor)
        assert size == length == case[6] and ptr == (ctx["copy"] if length else 1)
        if length:
            descriptor[8:16] = bytes(8)
    expected.extend(descriptor+record)
print("cases", len(cases), "missing", misses, "target", o.sha(expected))
for pc, ins in sorted(m.cache.items()):
    if 0x2c4a13c <= pc <= 0x2c4a1ac or 0x2c4fbe4 <= pc <= 0x2c4fcad:
        print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)

original = src.read_text(encoding="utf-8")
body, main = original.split("fn main()", 1)
main = main.replace("let payload = resume_coin(", "let input_address = coin.as_ptr().addr(); let payload = resume_coin(")
main = main.replace("        if let Some(name) = payload {",
                    (here/"observe.rs").read_text(encoding="utf-8")+"        if let Some(name) = payload {")
new = body[:body.index("        Err(error) => {", body.index("fn resume_coin("))]
new += "        Err(error) => dispatch_lookup_error(output, error),\n    }\n}\n"
new += (o.src/"resume_payload.rs").read_text(encoding="utf-8")
inputs = b"".join(cases)
for variant, code in [("old", body), ("new", new),
                      ("wrong-length", new.replace("&name.len()", "&name.len().wrapping_add(1)"))]:
    src.write_text(code+"fn main()"+main, encoding="utf-8")
    print(variant, o.sha(src.read_bytes()))
    exe = o.root/"observe"
    o.run(*parent["build"]["args"], "-L", o.root, "-o", exe)
    run = subprocess.run([exe], input=inputs, capture_output=True)
    if variant == "old":
        assert run.returncode and b"assertion" in run.stderr and b"left: 0" in run.stderr
        print("old descriptor has null pointer")
        continue
    run.check_returncode()
    assert len(run.stdout) == len(expected)
    bad = sum(run.stdout[i:i+155] != expected[i:i+155] for i in range(0, len(expected), 155))
    print(variant, o.sha(inputs), o.sha(run.stdout), bad)
    assert bad == (0 if variant == "new" else misses)

# Link the two miss failure edges to already placed rust-alloc bodies.
dependencies = Path("research/work-items/RE-001-node115-reserve-growth/linked.bin").read_bytes()
print("rust-alloc", o.sha(dependencies))
for address, offset in [(0x141e264, 67), (0x141e251, 19), (0x141e280, 38)]:
    raw, _ = o.body(address)
    assert dependencies[offset:offset+len(raw)] == raw
    print(hex(address), raw.hex())
slots = {0x64df498: 0x141e264, 0x64df490: 0x141e251, 0x64df6b0: 0x141e280,
         0x64df6a8: 0x5c827a0, 0x64df6b8: 0x1680e80}
for slot, dest in slots.items():
    line, = [l for l in ctx["rel"].splitlines() if l.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    print(line)


class Terminal(Exception):
    pass


def failure(case, invalid):
    cpu = d.machine()
    step = cpu.step
    events = []

    def alloc(machine):
        events.append(("alloc", machine.regs[x.RDI]))
        machine.regs[x.RAX] = 0

    def observe(ins):
        pc = ins.va
        r = cpu.regs
        if pc == 0x2c48f3c:
            cpu.memory.statics.update(slots)
            cpu.real.update(slots.values())
            cpu.slots[0x6355830] = alloc
        if pc == 0x421a943 and invalid:
            r[x.RBX] = 1 << 63
        if pc == 0x141e264:
            events.append(("error", r[x.RDI], r[x.RSI]))
        assert pc not in (0x421a971, 0x2c4a13c, 0x2c59480)
        dest = step(ins)
        if dest in (0x5c827a0, 0x1680e80):
            events.append((hex(dest), r[x.RDI], r[x.RSI]))
            raise Terminal
        return dest

    cpu.step = observe
    try:
        ctx["oracle"](cpu, case)
    except Terminal:
        print("failure", case[6], invalid, events)
        n = case[6]
        if invalid:
            assert events == [("error", 0, 1 << 63), ("0x1680e80", 0x456d73, 35)]
            assert o.data[0x456d73:0x456d73+17] == b"capacity overflow"
        else:
            assert events == [("alloc", n), ("error", 1, n), ("0x5c827a0", n, 1)]
        return
    raise AssertionError("expected terminal call")


for case in cases[-16:-6:2]:
    failure(case, False)
failure(cases[-16], True)
