"""Static #115 request insertion, signer lookup and vote storage."""
import runpy
import subprocess
import sys

if not __debug__:
    raise SystemExit("assertions required")
w = runpy.run_path("research/work-items/RE-011-node115-bridge-withdrawal-votes/verify.py")
from x86_115 import SHA256, load_image

image = load_image()
rel = image.relative()
v = w["V"]
tracker = 0x3f0eb10
print(SHA256, sys.version.split()[0])
for start in (w["OPEN"], w["FINALIZE"], v.SIGNER_FN, 0x455a430, 0x45541a0, tracker, 0x368c5b0, 0x36872c0, 0x3cdf6b0, 0x3689fd0, 0x36898b0, 0x3ce0ac0):
    print("FDE", *map(hex, image.exact_fde(start)))
assert rel[0x64e6478] == v.SIGNER_FN
trace = {}


import struct
from x86_115 import RDI, RSI, RDX, RCX, R8, R9


def run(lane, patches=None):
    b = w["Bridge"](image, rel, [(4, 1), (4, 2), (4, 3)], patches)
    b.step("open", 0x44, 0x88, 1500000, 7)
    mem = b.mem
    rows = []
    for i, signer in enumerate([1, 2, 1, 1, 3, 3]):
        if i == 2:
            b.set_validators([(4, 2), (4, 1), (4, 3)])
        value = bytearray(range(32))
        if (i in (1, 2, 4)) != bool(lane & 1):
            value[lane] += 128
        mem.put_bytes(v.OUT, bytes(112))
        mem.put_bytes(v.TIME, bytes([10+i])*12)
        mem.put_bytes(v.SIGNER, v.address(signer))
        mem.put_bytes(v.ACTION, bytes(value)+struct.pack("<QQ", 7, 1500000)
                      +v.address(0x44)+v.address(0x88))
        b.m.run(w["FINALIZE"], {RDI: v.OUT, RSI: v.BRIDGE, RDX: v.ACTION,
                                RCX: v.SIGNER, R8: v.HISTORY, R9: v.TIME})
        assert mem.read(v.OUT, 2) == v.OK_WORD
        row = mem.bytes_at(v.OUT, 35 if mem.read(v.OUT+2, 1) else 3)
        pending = b.row_rings(v.BRIDGE+0x98, 104)
        tracker_rows = b.row_rings(v.BRIDGE+0xd0, 104)
        row += bytes([len(pending), len(tracker_rows)])
        for item in tracker_rows:
            hashes = b.row_rings(item+32, 96)
            row += bytes([len(hashes)])
            for ptr in hashes:
                voters = b.ring(ptr+32, 32)
                row += mem.bytes_at(ptr, 32)+bytes([len(voters)])+b"".join(voters)
        finished = b.row_rings(v.BRIDGE+0x1a0, 48)
        if i == 5:
            key = struct.pack("<Q", 7)+v.address(0x44)
            assert len(finished) == 1
            stored = mem.bytes_at(finished[0], 28)
            assert stored == (key[:16]+key[:12] if patches else key)
            if patches:
                assert [mem.bytes_at(p, 28) for p in pending] == [key]
                print("control pending", key.hex(), "finished", stored.hex())
        rows.append(row+bytes([len(finished)])+b"".join(mem.bytes_at(p+32, 12) for p in finished))
    if not patches:
        for pc, ins in b.m.cache.items():
            if 0x44d7df5 <= pc < 0x44d7ef7 or pc in (0x3f0eb42, 0x368ce2a, 0x368ce40, 0x368ce47):
                trace[pc] = b.m.read_code(pc, ins.next-pc).hex()
    return rows


expected = [row for lane in range(32) for row in run(lane)]
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for i, buf in enumerate(expected):
    print(i//6, i%6, buf.hex())
assert trace[0x44d7e16] == "0f104c2478"
bad = run(31, {0x44d7e1a: 0x68})
assert bad[:5] == expected[-6:-1] and bad[-1] != expected[-1]
print("detected duplicated key half", bad[-1].hex())
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_hash_lanes",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", sum(map(len, actual)), "/", sum(map(len, expected)))
