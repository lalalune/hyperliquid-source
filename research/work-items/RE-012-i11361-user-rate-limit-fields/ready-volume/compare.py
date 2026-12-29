# SPDX-License-Identifier: MIT
"""RE-012 #11361 compare actual Rust reply arguments to the interpreted ready path."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "budget-row-readback"))
from readback import ROOT, MAX, check, configure, dump, exchange, image, rel, user, x

slots = (0x6443448, 0x6442998, 0x6442980, 0x64df480, 0x64df4a0)
starts = (0x29738e0, 0x297c880, 0x297d690, 0x2978dd0, 0x29b39f0,
          0x2a3bf20, 0x2b91990, 0x2a8a600)


def project(case, patches=None):
    fold, volumes, charged, reserved, key = case
    m = x.Machine(image, patches)
    events = configure(m, fold, volumes, charged, reserved, key)
    mem, r = m.memory, m.regs
    mem.statics.update({s: rel[s] for s in slots})
    request, out, handle, owner, outer, inner = [x.HEAP_BASE + i*4096 for i in range(6)]
    state = owner + 16
    lock = state + 0x6a8
    mem.put_bytes(request+8, user)
    mem.write(handle, 8, owner)
    mem.write(owner+0x160, 1, 0)
    mem.write(state+0xb00, 8, exchange)
    mem.write(state+0xb20, 1, 0)
    mem.write(state+0x128, 4, 10**9)
    mem.write(lock, 8, 0)
    r[x.RSP] = x.STACK_TOP - 4096
    r[x.RBX], r[x.R14], r[x.RDI] = request, out, handle
    buffers = iter([(64, outer), (48, inner)])

    def allocate(cpu):
        size, ptr = next(buffers)
        check(r[x.RDI] == size, "allocation")
        r[x.RAX] = ptr

    def clock(cpu):
        check(r[x.RDI] == 1, "clock")
        cpu.keep_rdx = True
        r[x.RAX], r[x.RDX] = 1, 0

    def elapsed(cpu):
        mem.put_bytes(r[x.RDI], bytes(24))

    m.real.update(starts[1:])
    m.slots[rel[0x64df480]] = allocate
    for s in (0x6442980, 0x64df4a0):
        m.slots[rel[s]] = lambda cpu: events.append("cleanup")
    m.calls[0x29e1c90] = lambda cpu: events.append("release")
    m.calls.update({0x5c842e0: clock, 0x5c84210: elapsed})
    pc, path = 0x2976385, []
    while pc != 0x2975c1f:
        check(len(path) < 900, "path bound")
        path.append(pc)
        if pc == 0x2b91990:
            check(mem.read(lock, 8) == 16 and r[x.RSI] == exchange, "guard")
        if pc in (0x2a3c155, 0x2a3c353):
            check(m.read_code(pc, 6).hex() == "f20f2a442460", "cvtsi2sd")
            value, = struct.unpack("<i", mem.bytes_at(r[x.RSP]+96, 4))
            m.set_low(0, x.to_bits(float(value)))
            pc += 6
        elif pc in (0x2a3c15b, 0x2a3c359, 0x2a3c07f):
            reg = int(pc != 0x2a3c07f)
            code = m.read_code(pc, 7)
            check(code[:3] == bytes([15, 20, 5+8*reg]), "unpcklps")
            addr = pc + 7 + int.from_bytes(code[3:], "little", signed=True)
            a, b = struct.unpack("<II", (m.xmm[reg] & MAX).to_bytes(8, "little"))
            c, d = struct.unpack("<II", mem.bytes_at(addr, 8))
            m.xmm[reg] = int.from_bytes(struct.pack("<4I", a, c, b, d), "little")
            pc += 7
        elif pc == 0x2a3c0c6:
            # Single-thread LOCK XADD [rdi],rax, absent from x86_115.decode.
            check(m.read_code(pc, 5).hex() == "f0480fc107" and r[x.RDI] == lock, "xadd")
            old = mem.read(lock, 8)
            mem.write(lock, 8, m.add_sub(old, r[x.RAX], 0, 8, False))
            r[x.RAX] = old
            pc += 5
        else:
            pc = m.step(x.decode(m.read_code, pc))
    check(mem.read(lock, 8) == 0, "release")
    check(events == ["fold"] + ["dex"]*len(volumes) + ["cleanup"]*2 + ["release"], "events")
    check(mem.read(out, 8) == 24 and all(a in path for a in starts[1:]), "ready")
    return mem.bytes_at(out+8, 32), path


def rust(inputs):
    src = (ROOT / "src/hl-node/src/user_rate_limit.rs").read_text(encoding="utf-8")
    body = src[src.index("const BASE_REQUESTS"):src.index("/// The arm-22 writer")]
    print("Rust arithmetic fragment SHA256", hashlib.sha256(body.encode()).hexdigest())
    harness = body + r'''
fn reply(volume: f64, used: u64, cap: u64, surplus: u64) -> String {
    format!("{:016x} {} {} {}", volume.to_bits(), used, cap, surplus)
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        println!("{}", json(words.next().unwrap(), words.next().unwrap(), words.next().unwrap()));
    }
}
'''
    print(subprocess.check_output(["rustc", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "projection"
        subprocess.run(["rustc", "--edition=2021", "-O", "-C", "overflow-checks=on",
                        "-", "-o", exe], input=harness, text=True, check=True)
        lines = subprocess.check_output([exe], text=True, input=inputs).splitlines()
    for line in lines:
        bits, *rest = line.split()
        yield struct.pack("<4Q", int(bits, 16), *map(int, rest))


def compare(case, expected, patches=None):
    raw, path = project(case, patches)
    check(raw == expected, "payload")
    return path


cases = [(98, [1, None, 2], 142, 100, user), (99, [], 7, 107, bytes(20))]
cases.extend((v, [], a, b, user) for v in
             [0, 99, 100, 25000050, 2**32-1, 2**32, 2**53-1, 2**53+1, 2**53+3,
              2**63-1, 2**63, MAX-16, MAX] for a, b in [(7, 107), (MAX, 0)])
inputs = "".join(f"{f+sum(n or 0 for n in vs)} {a if k == user else 0} {b if k == user else 0}\n"
                 for f, vs, a, b, k in cases)
seen = set()
results = list(rust(inputs))
for i, (case, expected) in enumerate(zip(cases, results, strict=True)):
    path = compare(case, expected)
    seen.update(path)
    print("PASS", case[:4], "hit" if case[4] == user else "miss", expected.hex(), len(path))
    if i == 0:
        print("ordered VA", " ".join(f"{a:x}" for a in path))
dump(starts, seen)
for s in slots:
    print("RELATIVE %#x -> %#x" % (s, rel[s]))
for a, size in [(0x451210, 16), (0x450170, 16), (0x459498, 8)]:
    off = image.offset(a)
    print("DATA %#x" % a, image.blob[off:off+size].hex())
for addr, before, after in [(0x2a3c08a, 0x68, 0x60), (0x2a3c0a9, 0x5e, 0x59),
                             (0x2a3c46a, 0, 8), (0x2a3c0bb, 0xf0, 0xf1)]:
    check(image.blob[image.offset(addr)] == before, "site")
    try:
        compare(cases[0], results[0], {addr: after})
    except ValueError as err:
        check(str(err) == ("release" if addr == 0x2a3c0bb else "payload"), "reason")
        print("REJECT %x %02x->%02x" % (addr, before, after), err)
    else:
        raise ValueError("missed corruption")
