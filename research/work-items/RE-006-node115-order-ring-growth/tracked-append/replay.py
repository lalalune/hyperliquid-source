"""Generate successful owner traces with independently clobbered tracker returns."""
import hashlib
import struct
import subprocess
import sys
import capstone
import book_insert_ring_115 as b


class Trace(b.Harness):
    def on_grow(self, machine):
        super().on_grow(machine)
        # As in append-transition, correct the stub minimum for capacity one.
        if self.case.cap == 1:
            machine.memory.write(machine.regs[b.RDI], 8, 4)
            machine.memory.put_bytes(b.GROWN + 64, bytes([b.COPY_FILL])*64)

    def on_track(self, machine):
        super().on_track(machine)
        machine.regs[b.RAX] = self.case.seed & 1
        machine.regs[b.RDX] = 0xdeadbeef

    def on_insert(self, machine):
        super().on_insert(machine)
        # Distinguish post-call copy from original order bytes.
        machine.memory.write(machine.regs[b.RSI], 4, self.case.seed ^ 0x87654321)


image = b.load_image()
print(b.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
t = Trace(image)
data = bytearray()
cases = full = 0
for twin, owner in enumerate(b.OWNERS):
    va = owner["owner"]
    assert image.exact_fde(va) == (va, va + 663)
    off = image.offset(va)
    body = image.blob[off:off+663]
    print(hex(va), hex(off), hashlib.sha256(body).hexdigest())
    ops = {i.address-va: i for i in md.disasm(body, va)}
    for at, i in ops.items():
        if 0x1af <= at <= 0x247:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert ops[0x1af].op_str == hex(owner["insert"])
    assert ops[0x1d7].op_str == hex(b.TRACK)
    for cap in range(9):
        for head in range(max(1, cap)):
            for length in range(cap+1):
                j = cases + 1
                c = b.Case(twin=twin, kind=1, seed=j, side=j%2, key=j, cap=cap,
                           head=head, length=length, found=j%2, cached=900,
                           f0=2**64-j, dc=2**31+j, arg_q=j<<40, arg_d=2**32-j,
                           result=[0, 2**64-1, 2**63+j, j][j%4])
                out = t.run(c)
                track, = [e for e in out["events"] if e[0] == "track"]
                assert track[1] == b.LEVEL+0x50 and track[5] == b.TRACK_LOCATION
                assert track[2:5] == (c.f0,c.dc,c.result)
                assert out["ret"] == c.result
                size, _, after, count = struct.unpack_from("<4Q", out["level"], 16)
                assert count == length+1 and after == (0 if length == cap else head)
                assert len(out["ring"]) == size*32
                data.extend(bytes([cap, head, length, size]))
                data.extend(struct.pack("<QIIQIQ",c.f0,c.dc,j^0x87654321,c.arg_q,c.arg_d,c.result))
                data.extend(struct.pack("<QIQQ", *track[2:5], out["ret"]))
                for slot in range(cap):
                    data.extend(b.ring_slot(slot))
                data.extend(out["ring"])
                cases += 1
                full += length == cap
    # Change mov rax,rbx to mov rax,rax. The decoder sees the same opcode.
    assert ops[0x244].bytes.hex() == "4889d8"
    bad = Trace(image, {va+0x246: 0xc0})
    assert bad.run(c.patched(result=2**64-1))["ret"] != 2**64-1
    print("detected lost return", hex(va+0x246))
print(cases, full, hashlib.sha256(data).hexdigest())
subprocess.run([sys.argv[1]], input=data, check=True)
for at in (4+36, 4+36+12, 4+36+20):
    bad = data.copy()
    bad[at] ^= 1
    assert subprocess.run([sys.argv[1]],input=bad,capture_output=True).returncode == 101
    print("rejected corrupt trace at", at)
