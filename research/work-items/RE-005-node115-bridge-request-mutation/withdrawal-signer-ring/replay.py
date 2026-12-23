"""Compare nested wrapped epoch/validator rings with logical Rust snapshots."""
import subprocess
import sys

sys.path.insert(0, "tools")
from x86_115 import Machine, load_image, SHA256, HEAP_BASE, RDI, RSI, RDX, RCX

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
print(SHA256, sys.version.split()[0])
entry, search = 0x36ca5b0, 0x4551810
for start, end in [(entry, 0x36ca93b), (search, 0x455192b)]:
    assert image.exact_fde(start) == (start, end)
    print("FDE", hex(start), hex(end))
assert image.relative()[0x64e6478] == entry
high = 1 << 63
epochs = [1, high-1, high+1, 2*high-1]
queries = [0, 1, high-1, high, high+1, high+2, 2*high-2, 2*high-1]
history, data, out, signer = [HEAP_BASE+i for i in (0, 4096, 512, 768)]
trace = {}


def run(epoch, suffix, head, first, reverse=False, patches=None):
    m = Machine(image, patches)
    m.real = {search}
    mem = m.memory
    mem.reset()

    def ring(base, cap, ptr, offset, length):
        for i, v in enumerate([cap, ptr, offset, length]):
            mem.write(base+8*i, 8, v)

    ring(history, 5, data, head, 4)
    for n, key in enumerate(epochs):
        slot = data + 56*((head+n) % 5)
        mem.write(slot, 8, key)
        ptr = data + 4096*(n+1)
        ring(slot+8, 7, ptr, first, 5)
        for i, tag in enumerate([0, 1, 0, 2, 0]):
            row = ptr + 104*((first+i) % 7)
            mem.put_bytes(row, bytes([n]+[129]*30+[4-i if reverse else i]))
            mem.put_bytes(row+64, bytes([83]*19+[tag]))
    mem.put_bytes(signer, bytes([83]*19+[suffix]))
    mem.put_bytes(out, bytes([204]*112))
    assert m.run(entry, {RDI: out, RSI: history, RDX: signer, RCX: epoch}) == out
    if not patches:
        assert search in m.seen
        for pc, row in m.cache.items():
            trace[pc] = m.read_code(pc, row.next-pc).hex()
    return mem.bytes_at(out, 112)


cases = [(e, s) for e in queries for s in range(4)]
expected = [run(*c, 0, 0) for c in cases]
for head in range(5):
    for first in range(7):
        assert [run(*c, head, first) for c in cases] == expected
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for case, buf in zip(cases, expected):
    print(case, buf.hex())
bad = run(1, 0, 3, 5, reverse=True)
assert bad[33] == 0 and expected[4][33] == 4
print("unsorted", bad.hex())
for addr in (0x36ca7c7, 0x36ca828, 0x36ca919, 0x36ca929, 0x36ca6ed):
    old = image.blob[image.offset(addr)]
    index = {0x36ca929: 7, 0x36ca6ed: 0}.get(addr, 4)
    assert run(*cases[index], 3, 5, patches={addr: old ^ 1}) != expected[index]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_signer_ring",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", len(actual)*112, "/", len(expected)*112, "rotations", 35)
