"""Interpret the two Locus ust paths of createSubAccount, without executing the ELF."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, PROBE, INSERT = 0x285C7E0, 0x26FE6D0, 0x26F6BD0
STATE = x.HEAP_BASE
UST, ROWS, CTRL, OUT = STATE + 0x968, STATE + 0x5000, STATE + 0x6100, STATE + 0x7000
SP = x.STACK_TOP - 0x400
CHILD = bytes(range(1, 21))


def check(ok, message):
    if not ok:
        raise ValueError(message)


def table(image, patches=None):
    m = x.Machine(image, patches)
    m.memory.reset(0x8000)
    # IndexMap with room for fourteen entries. Give every key the same
    # synthetic hash so that a lookup must distinguish actual addresses.
    for i, word in enumerate((14, ROWS, 0, CTRL, 15, 14, 0, 11, 22)):
        m.memory.write(UST + 8 * i, 8, word)
    m.memory.put_bytes(CTRL, b"\xff" * 32)
    m.real = {PROBE, INSERT}
    return m


def trace(m, pc, stops, key):
    def hashed(cpu):
        r = cpu.regs
        check((r[x.RDI], r[x.RSI]) == (11, 22), "wrong hasher")
        check(cpu.memory.bytes_at(r[x.RDX], 20) == key, "wrong key")
        r[x.RAX] = 0

    m.calls[0x2B6E540] = hashed
    # No registers or scratch bytes from an earlier slice are inputs.
    m.regs[:] = [x.POISON] * 16
    m.xmm[:] = [x.POISON | x.POISON << 64] * 16
    m.regs[x.RSP] = SP
    m.regs[x.R13] = STATE
    m.regs[x.R15] = OUT
    for _ in range(2000):
        if pc in stops:
            check(m.regs[x.RSP] == SP, "unbalanced stack")
            return pc
        pc = m.step(x.decode(m.read_code, pc))
    raise ValueError("step limit")


def lookup(m, key):
    # Successful address derivation at 0x285c84b. Stop at the first
    # owner lookup on a miss or at construction of the error on a hit.
    m.memory.put_bytes(SP, b"\xa5" * 0x248)
    m.memory.put_bytes(OUT, b"\xa5" * 0x60)
    m.memory.write(SP + 0x90, 2, 0x1A2)
    m.memory.put_bytes(SP + 0x92, key)
    stop = trace(m, 0x285C851, {0x285C8FE, 0x285CEEE}, key)
    if stop == 0x285C8FE:
        return "volume"
    check(m.memory.read(OUT, 1) == 0x0F, "error discriminant")
    check(m.memory.bytes_at(OUT + 0x12, 20) == key, "collision key")
    return hex(m.memory.read(OUT + 0x10, 2))


def insert(m, key, index):
    # After successful registration and fee selection, before spot setup.
    m.memory.put_bytes(SP, b"\xa5" * 0x248)
    m.memory.put_bytes(SP + 0x20, key)
    trace(m, 0x285D01D, {0x285D0C2}, key)
    row = ROWS + index * 0x60
    check(m.memory.read(UST + 16, 8) == index + 1, "row count")
    check(m.memory.read(UST + 48, 8) == index + 1, "bucket count")
    check(m.memory.bytes_at(row + 0x48, 20) == key, "inserted key")
    check(m.memory.read(row + 0x10, 8) == 0, "child charged")
    check(m.memory.read(row + 0x38, 12) == 0xF6401A, "initial time")


def main():
    image = x.load_image(expected=DIGEST)
    print("node #115", DIGEST)
    for f in (0x2C182B0, ENTRY, PROBE, INSERT):
        start, end = image.exact_fde(f)
        print(f"FDE [{start:#x}, {end:#x})")
    for f, site, dest in ((0x2C182B0, 0x2C185B7, ENTRY),
                          (ENTRY, 0x285C960, 0x2A8AE60),
                          (ENTRY, 0x285D0BD, INSERT)):
        rows = x.decode_range(image, *image.exact_fde(f))
        check(any(r.va == site and r.op == "call" and r.target == dest for r in rows),
              f"call at {site:#x}")
        print(f"{site:#x} calls {dest:#x}")
    m = table(image)
    check(lookup(m, CHILD) == "volume", "empty")
    insert(m, CHILD, 0)
    check(lookup(m, CHILD) == "0xe7", "singleton")
    print("empty -> volume, insert -> zero weight, singleton hit -> 0xe7")
    for i in range(20):
        other = bytearray(CHILD)
        other[i] ^= 1
        check(lookup(m, bytes(other)) == "volume", f"singleton byte {i}")
    sibling = CHILD[:-1] + bytes([CHILD[-1] ^ 1])
    insert(m, sibling, 1)
    for key in (CHILD, sibling):
        check(lookup(m, key) == "0xe7", "multi hit")
    check(lookup(m, bytes(20)) == "volume", "multi miss")
    print("20 singleton near misses -> volume, colliding hashes -> 2 hits and 1 miss")

    # Change the refusal tag and the key store separately in memory.
    for at, expected in ((0x285CAE7, "0xe6"), (0x26F6D7E, "inserted key")):
        mutated = table(image, {at: image.blob[image.offset(at)] ^ 1})
        try:
            insert(mutated, CHILD, 0)
            observed = lookup(mutated, CHILD)
        except ValueError as error:
            observed = str(error)
        check(observed == expected, f"mutation at {at:#x}: {observed}")
        print(f"mutant {at:#x} detected: {observed}")


if __name__ == "__main__":
    main()
