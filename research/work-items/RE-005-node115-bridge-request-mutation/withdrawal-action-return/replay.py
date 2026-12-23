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
limit = 922337203685477580
cases = [(seed, amount, tag) for seed in [128, 64] for amount, tag in
         [(limit, 43), (2**64-1, 155), (limit-1, 418), (0, 43), (1, 155)]]
cases.append((0, 0, None))
trace = {}


def run(seed, amount, tag, patches=None):
    m = Machine(image, patches)
    mem = m.memory
    mem.reset()
    mem.statics.update(slots)
    mem.put_bytes(payload, bytes(40) + amount.to_bytes(8, "little") + bytes(40))
    mem.write(ex + 0xba0 + 0x98, 8, 1 << 63)
    mem.write(ex + 0xba0 + 0xa0, 8, 0)
    scratch = STACK_TOP - 0x290
    mem.put_bytes(scratch, bytes(seed ^ i for i in range(112)))

    def lookup(mm):
        mem.put_bytes(mm.regs[RDI], tag.to_bytes(2, "little") + bytes(range(2, 112)))

    def pending(mm):
        mem.put_bytes(mm.regs[RDI], b"\xa2\x01" + bytes(110))

    if tag is None:
        m.slots[state] = pending
    else:
        m.real = {state}
        m.slots[signer] = lookup
    assert m.run(action, {RDI: out, RSI: ex, RDX: payload+48, RCX: payload}) == out
    if not patches:
        assert (state in m.seen) == (tag is not None and amount < limit)
        assert (0x44d7d90 in m.seen) == (tag == 418)
        for pc, row in m.cache.items():
            trace[pc] = m.read_code(pc, row.next - pc).hex()
    return mem.bytes_at(out, 112)


expected = [run(*case) for case in cases]
for pc in sorted(trace):
    print(hex(pc), trace[pc])
for pc, index in [(0x2c02fa3, 0), (0x44d7d90, 2), (0x2c02fb1, 2),
                  (0x2c02ff9, 3), (0x2c02f97, 10)]:
    addr = pc + len(trace[pc])//2 - 1
    old = image.blob[image.offset(addr)]
    assert run(*cases[index], {addr: old ^ 1}) != expected[index]
    print("detected", hex(addr), hex(old), hex(old ^ 1))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_action_return",
            "--", "--nocapture"]
    print(*args)
    rows = subprocess.check_output(args, text=True).splitlines()
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in rows if line.startswith("image [")]
    assert actual == expected
    print("matched", len(actual)*112, "/", len(expected)*112)
for case, buf in zip(cases, expected):
    print(case, buf.hex())
