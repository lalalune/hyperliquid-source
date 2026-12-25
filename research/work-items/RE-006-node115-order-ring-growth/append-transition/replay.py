"""Compare Rust to the existing static instruction evaluator, not spec_insert."""
import hashlib
import struct
import subprocess
import sys
import capstone
import book_insert_ring_115 as b

image = b.load_image()
print(sys.version.split()[0], capstone.__version__, b.SHA256)

class LinearGrowth(b.Harness):
    def on_grow(self, machine):
        super().on_grow(machine)
        # Preserve the linearized oracle but enforce the observed minimum.
        at = machine.regs[b.RDI]
        if machine.memory.read(at, 8) == 2:
            machine.memory.write(at, 8, 4)
            machine.memory.put_bytes(b.GROWN + 64, bytes([b.COPY_FILL])*64)


harness = LinearGrowth(image)
data = bytearray()
full = total = 0
for twin, owner in enumerate(b.OWNERS):
    va = owner["owner"]
    assert image.exact_fde(va) == (va, va + 663)
    at = image.offset(va)
    body = image.blob[at:at+663]
    print(hex(va), hashlib.sha256(body).hexdigest())
    tail = body[0x1dc:0x244]
    print(hex(va+0x1dc), tail.hex())
    for cap in range(9):
        for head in range(max(1, cap)):
            for length in range(cap+1):
                i = total + 1
                c = b.Case(twin=twin, kind=1, seed=i, side=i%2, key=i, cap=cap,
                           head=head, length=length, found=i%2, cached=900,
                           f0=2**64-i, dc=2**31+i, arg_q=i<<40, arg_d=2**32-i)
                out = harness.run(c)
                size, _, after, count = struct.unpack_from("<4Q", out["level"], 16)
                assert count == length+1 and after == (0 if length == cap else head)
                assert len(out["ring"]) == 32*size
                data.extend(bytes([cap, head, length, size]))
                data.extend(struct.pack("<QI4sQI", c.f0, c.dc, b.order_for(c)[:4], c.arg_q, c.arg_d))
                for slot in range(cap):
                    data.extend(b.ring_slot(slot))
                data.extend(out["ring"])
                full += length == cap
                total += 1
    # Move the 16-byte store one byte into the trailing canary.
    assert body[0x243] == 12
    mutant = LinearGrowth(image, {va+0x243: 13})
    assert mutant.run(c)["ring"] != out["ring"]
    print("store displacement corruption detected", hex(va+0x243))
print("cases", total, "full", full, "nonfull", total-full, hashlib.sha256(data).hexdigest())
def check(payload):
    return subprocess.run([sys.argv[1]], input=payload, capture_output=True)
result = check(data)
if result.returncode:
    sys.exit(result.stderr.decode())
assert result.stdout.decode().strip() == f"{total} matched"
print(result.stdout.decode().strip())
data[4] ^= 1
assert check(data).returncode == 101
print("saved word corruption rejected")
