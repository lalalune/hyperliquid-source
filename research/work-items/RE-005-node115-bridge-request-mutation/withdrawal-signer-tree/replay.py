"""Record both pointers at every validator tree iterator return to the signer."""
import subprocess
import sys

sys.path.insert(0, "tools")
from x86_115 import Machine, load_image, SHA256, HEAP_BASE, RDI, RSI, RDX, RCX, RAX

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
print(SHA256, sys.version.split()[0])
entry, iterator = 0x36ca5b0, 0x37c5530
for start, end in [(entry, 0x36ca93b), (iterator, 0x37c5759)]:
    assert image.exact_fde(start) == (start, end)
    print("FDE", hex(start), hex(end))
assert image.relative()[0x64e6478] == entry
history, epoch, out, signer = [HEAP_BASE+i for i in (0, 4096, 512, 768)]
trace = {}


class Scan(Machine):
    def step(self, row):
        pc = super().step(row)
        if pc == 0x36ca8a8:
            key = self.regs[RAX]
            self.pairs.append((key, self.regs[RDX]) if key else None)
        return pc


def run(duplicate, suffix, patches=None):
    m = Scan(image, patches)
    m.pairs = []
    m.real = {iterator}
    mem = m.memory
    mem.reset()
    nodes = iter(range(epoch+4096, epoch+4096*16, 4096))
    order = []

    def build(height, parent=0, edge=0):
        base = next(nodes)
        count = 1 if height == 2 else 5
        mem.write(base+0x160, 8, parent)
        mem.write(base+0x480, 2, edge)
        mem.write(base+0x482, 2, count)
        for j in range(count+1):
            if height:
                child = build(height-1, base, j)
                mem.write(base+0x488+8*j, 8, child)
            if j == count:
                break
            i = len(order)
            key, value = base+32*j, base+0x168+72*j
            order.append((key, value))
            mem.put_bytes(key, bytes([39]*15+[i]+[39]*15+[255-i]))
            tag = 0 if duplicate and i in (0, 5, 35, 41, 70) else i
            mem.put_bytes(value+32, bytes([121]*19+[tag]))
        return base

    root = build(2)
    assert len(order) == 71
    for base, ptr, height, count in [(history, epoch, 0, 1), (epoch, root, 2, 71)]:
        for j, word in enumerate([1 << 63, ptr, height, count]):
            mem.write(base+8*j, 8, word)
    mem.write(epoch+0x272, 2, 1)
    mem.write(epoch+0x218, 8, 9)
    mem.put_bytes(signer, bytes([121]*19+[suffix]))
    mem.put_bytes(out, bytes([171]*112))
    assert m.run(entry, {RDI: out, RSI: history, RDX: signer, RCX: 9}) == out
    if not patches:
        assert m.pairs == order + [None]
        assert {0x37c5630, 0x37c5680, 0x37c5573} <= m.seen
        if not duplicate and suffix == 0:
            for i, pair in enumerate(m.pairs):
                print("return", i, pair)
        for pc, row in m.cache.items():
            trace[pc] = m.read_code(pc, row.next-pc).hex()
    return mem.bytes_at(out, 112)


cases = [(d, i) for d in (False, True) for i in range(72)]
expected = [run(*case) for case in cases]
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for case, buf in zip(cases, expected):
    print(case, buf.hex())
for addr in (0x37c5713, 0x36ca8bf, 0x36ca8e6, 0x36ca919, 0x36ca929):
    old = image.blob[image.offset(addr)]
    index = 71 if addr == 0x36ca929 else 35
    assert run(*cases[index], patches={addr: old ^ 1}) != expected[index]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_signer_tree",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", len(actual)*112, "/", len(expected)*112)
