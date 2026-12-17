"""RE-010 #3919. Static slot search through the release call site."""
import x86_115 as x

elf = x.load_image()
print("node #115", x.SHA256)
assert elf.fde(0x23d0194) == (0x23ce3e0, 0x23d05fa)
assert (0x64e5a48, 8, 0x4487db0, 0) in elf.relocations()


def trace(slot, keys, patch=None):
    cpu = x.Machine(elf, patch)
    sp = x.STACK_TOP - 0x800
    book, user, row, root = (x.HEAP_BASE + n * 0x1000 for n in range(4))
    put = cpu.memory.write
    cpu.regs[x.RSP] = sp
    cpu.regs[x.RAX] = row
    put(sp + 8, 8, book)
    put(sp + 0x10, 8, slot)
    put(sp + 0x38, 8, user)
    put(row + 0x40, 8, root if keys else 0)
    put(root + 0x62, 2, len(keys))
    for i, key in enumerate(keys):
        put(root + 8 + 8*i, 8, key)
    events = []
    for target in (0x26e02a0, 0x23f6680, 0x2a8b370):
        cpu.calls[target] = lambda _, t=target: events.append(t)
    pc = 0x23d018f
    for _ in range(250):
        if pc == 0x23d029c:
            assert cpu.read_code(pc, 6) == bytes.fromhex("ff15a6571104")
            assert cpu.regs[x.RDX] == user
            return events
        assert 0x23d018f <= pc < 0x23d029c
        pc = cpu.step(x.decode(cpu.read_code, pc))
    raise AssertionError("search did not terminate")


def account(keys):
    # The two Rust orders allocate slots 0 and 1. Resolve the count row
    # as in ../rest-count, then interpret only the guarded subtraction.
    cpu = x.Machine(elf)
    cpu.regs[x.RAX] = x.HEAP_BASE
    cpu.memory.write(x.HEAP_BASE + 0x20, 8, 3)
    for target in trace(1, keys):
        if target == 0x23f6680:
            pc = 0x23f673f
            while pc < 0x23f674f:
                pc = cpu.step(x.decode(cpu.read_code, pc))
            assert pc == 0x23f674f
    return cpu.memory.read(x.HEAP_BASE + 0x20, 8)


hit = [0x26e02a0, 0x23f6680, 0x2a8b370]
miss = [0x2a8b370]
for keys in ([], [1, 3], [0, 1, 2, 3]):
    for slot in range(5):
        calls = trace(slot, keys)
        assert calls == (hit if slot in keys else miss)
        print(keys, slot, *map(hex, calls), "-> 0x23d029c")
# Redirect the null-root or exhausted-leaf branch to the hit block.
for at, old, new, keys in [(0x23d01a2, 0xc2, 0x53, []),
                           (0x23d01f1, 0x76, 0x07, [1, 3])]:
    assert elf.blob[elf.offset(at)] == old
    calls = trace(2, keys, {at: new})
    assert calls == hit
    print("mutant", hex(at), hex(old), "->", hex(new), *map(hex, calls))
for keys in ([0, 1], [0]):
    print(f"indexed={str(1 in keys).lower()} account={account(keys)}")
