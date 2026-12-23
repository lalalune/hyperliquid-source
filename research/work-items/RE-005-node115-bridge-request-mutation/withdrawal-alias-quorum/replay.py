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
for start in (w["OPEN"], w["FINALIZE"], v.SIGNER_FN, 0x455a430, 0x45541a0, tracker, 0x3689fd0, 0x36898b0, 0x3ce0ac0):
    print("FDE", *map(hex, image.exact_fde(start)))
assert rel[0x64e6478] == v.SIGNER_FN
nonce = 0xffeeddccbbaa9988
terms = (0x44, 0x88, 1500000, nonce)
trace = {}


def run(power, patches=None):
    b = w["Bridge"](image, rel, [(10-power, 1), (power, 1), (2, 2)], patches)
    b.step("open", *terms)
    mem = b.mem
    rows = []
    for i, signer in enumerate((1, 1, 2, 1)):
        b.step("final", signer, *terms, 0x71, (4100+i, 502+i, 603+i))
        status = mem.read(v.OUT, 2)
        size = 2 if status != v.OK_WORD else 35 if mem.read(v.OUT+2, 1) else 3
        row = mem.bytes_at(v.OUT, size)
        for offset, stride in [(0x98, 104), (0xd0, 104), (0x1a0, 48)]:
            items = b.row_rings(v.BRIDGE+offset, stride)
            row += bytes([len(items)])
            for item in items:
                row += mem.bytes_at(item, 28)
                if offset == 0xd0:
                    value, = b.row_rings(item+32, 96)
                    row += mem.bytes_at(value, 32)+b"".join(b.ring(value+32, 32))
                if offset == 0x1a0:
                    row += mem.bytes_at(item+32, 12)
        rows.append(row)
    if not patches:
        for pc, ins in b.m.cache.items():
            if 0x44d7daa <= pc < 0x44d7f07:
                trace[pc] = b.m.read_code(pc, ins.next-pc).hex()
    return rows


expected = [row for p in range(1, 10) for row in run(p)]
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for i, buf in enumerate(expected):
    print(i//4+1, i%4, buf.hex())
for addr in (0x44d7ef6, 0x44d7efc, 0x44d7d94):
    old = image.blob[image.offset(addr)]
    assert run(7, {addr: old ^ 1}) != expected[24:28]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_alias_quorum",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", sum(map(len, actual)), "/", sum(map(len, expected)))
