"""Static #115 action -> state return, with initialized synthetic memory."""
import subprocess
import sys

sys.path.insert(0, "tools")
from x86_115 import (Machine, load_image, SHA256, STACK_TOP, HEAP_BASE,
                     RDI, RSI, RDX, RCX)

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
print(SHA256, sys.version.split()[0])
rel = image.relative()
action, state, signer = 0x2c02dd0, 0x44d7b10, 0x36ca5b0
for start, end in [(action, 0x2c03083), (state, 0x44d7f07), (signer, 0x36ca93b)]:
    assert image.exact_fde(start) == (start, end)
    print("FDE", hex(start), hex(end))
slots = {0x64e7a68: state, 0x64e6478: signer}
for slot, target in slots.items():
    assert rel[slot] == target
    print(hex(slot), hex(target))

ex, payload, out = [HEAP_BASE + i for i in (0x10000, 0x2000, 0x3000)]
epoch = (1 << 63) + 7
cases = [(seed, key) for seed in (0x80, 0x40) for key in (None, 7, epoch, epoch+1)]
cases += [(128, epoch, i) for i in range(21)]
trace = {}


def run(seed, key, flip=None, *, patches=None):
    m = Machine(image, patches)
    mem = m.memory
    mem.reset()
    mem.statics.update(slots)
    m.real = {state, signer}
    mem.put_bytes(payload, bytes(88))
    history, root = ex + 0x3f08, ex + 0x6000
    mem.write(history, 8, 1 << 63)
    mem.write(history + 8, 8, root if key is not None else 0)
    mem.write(history + 16, 8, 0)
    mem.write(history + 0x58, 8, epoch)
    if key is not None:
        mem.write(root + 0x272, 2, 1)
        mem.write(root + 0x218, 8, key)
        mem.put_bytes(root, bytes(48))
        mem.write(root+8, 8, 8)
    if flip is not None:
        entry = root + 0x1000
        mem.write(root, 8, 1)
        mem.write(root+8, 8, entry)
        mem.write(root+24, 8, 1)
        mem.put_bytes(entry, bytes(range(32)))
        mem.put_bytes(entry+64, bytes(int(i == flip) for i in range(20)))
    mem.write(ex+0xba0+0x98, 8, 1 << 63)
    mem.write(ex+0xba0+0xa0, 8, 0)
    mem.put_bytes(STACK_TOP - 0x290, bytes([0x33])*112)
    mem.put_bytes(STACK_TOP - 0x430, bytes(seed ^ i for i in range(112)))
    assert m.run(action, {RDI: out, RSI: ex, RDX: payload+48, RCX: payload}) == out
    if not patches:
        assert {state, signer, 0x2c02fa9} <= m.seen
        assert (0x44d7d90 in m.seen) == (flip == 20)
        assert (0x36ca6e1 in m.seen) == (key != epoch)
        for pc, row in m.cache.items():
            trace[pc] = m.read_code(pc, row.next - pc).hex()
    return mem.bytes_at(STACK_TOP - 0x430, 112) + mem.bytes_at(out, 112)


expected = [run(*case) for case in cases]
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for case, buf in zip(cases, expected):
    print(case, buf.hex())
for addr, index in [(0x44d7b64, 2), (0x36ca6ed, 0), (0x36ca929, 2),
                    (0x36ca7c7, 28), (0x36ca919, 28), (0x44d7d94, 28)]:
    old = image.blob[image.offset(addr)]
    assert run(*cases[index], patches={addr: old ^ 1}) != expected[index]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_epoch_return",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", len(actual)*224, "/", len(expected)*224)
