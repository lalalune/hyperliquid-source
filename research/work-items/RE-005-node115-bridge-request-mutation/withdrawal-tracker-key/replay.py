"""Static #115 request insertion, signer lookup and vote storage."""
import runpy
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("assertions required")
w = runpy.run_path("research/work-items/RE-011-node115-bridge-withdrawal-votes/verify.py")
from x86_115 import SHA256, RDI, RSI, RDX, RCX, R8, R9, load_image

image = load_image()
rel = image.relative()
v = w["V"]
tracker = 0x3f0eb10
print(SHA256, sys.version.split()[0])
for start in (w["OPEN"], w["FINALIZE"], v.SIGNER_FN, 0x455a430, 0x45541a0, tracker):
    print("FDE", *map(hex, image.exact_fde(start)))
assert rel[0x64e6478] == v.SIGNER_FN
nonce = 0xffeeddccbbaa9988
terms = (0x44, 0x88, 1500000, nonce)
trace = {}


def run(index, patches=None):
    b = w["Bridge"](image, rel, [(1, 1), (1, 1), (1, 2), (1, 3)], patches)
    m, mem = b.m, b.mem
    chosen = bytearray([33]*32)
    chosen[index] = 34
    mem.put_bytes(v.ROWS, bytes([33]*32))
    mem.put_bytes(v.ROWS+104, chosen)
    b.step("open", *terms)
    votes = []
    step = m.step

    def observe(row):
        pc = step(row)
        if pc == tracker:
            assert m.regs[RSI] == v.BRIDGE+0xb8 and m.regs[R9] == v.HISTORY
            votes.append(mem.bytes_at(m.regs[RDX], 28) + mem.bytes_at(m.regs[RCX], 32)
                         + mem.bytes_at(m.regs[R8], 33))
        return pc

    m.step = observe
    mem.put_bytes(v.SIGNER, v.address(1))
    mem.put_bytes(v.TIME, bytes(12))
    mem.put_bytes(v.ACTION, bytes(range(32))+struct.pack("<QQ", nonce, terms[2])
                  + v.address(terms[0])+v.address(terms[1]))
    m.run(w["FINALIZE"], {RDI: v.OUT, RSI: v.BRIDGE, RDX: v.ACTION,
                          RCX: v.SIGNER, R8: v.HISTORY, R9: v.TIME})
    if not patches:
        assert {0x44d7df5, tracker, v.SIGNER_FN, 0x455a430, 0x45541a0} <= m.seen
        for pc, row in m.cache.items():
            if 0x44d7b10 <= pc < 0x44d7f07 or 0x36ca5b0 <= pc < 0x36ca93b:
                trace[pc] = m.read_code(pc, row.next-pc).hex()
    result = mem.bytes_at(v.OUT, 3)+b"".join(votes)
    for row in b.row_rings(v.BRIDGE+0xd0, 104):
        result += mem.bytes_at(row, 28)
        for value in b.row_rings(row+32, 96):
            result += mem.bytes_at(value, 32)+b"".join(b.ring(value+32, 32))
    return result


expected = [run(i) for i in range(32)]
assert all(len(row) == 188 for row in expected)
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for i, buf in enumerate(expected):
    print(i, buf.hex())
for addr in (0x44d7b85, 0x44d7b8a, 0x44d7dc5, 0x44d7dca):
    old = image.blob[image.offset(addr)]
    assert run(16, {addr: old ^ 1}) != expected[16]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_tracker_key",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", len(actual)*188, "/", len(expected)*188)
