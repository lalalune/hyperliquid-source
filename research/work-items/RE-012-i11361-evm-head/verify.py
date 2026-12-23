#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: which number node #115 gives a HyperEVM block and answers for eth_blockNumber.

Interprets the head reader 0x2a3eb60 whole, and two parts of the block builder 0x29a6b90: the
instructions that form the number of the new block, and its commit into the EVM state from
0x29a954e to 0x29a980f. The pinned ELF is read as data and never executed.
"""
import importlib.util
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "estimate_gas_search", HERE.parent / "RE-012-i11361-estimate-gas-search" / "verify.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
V, X, H, require = E.V, E.X, E.H, E.require

READER, BUILDER = 0x2A3EB60, 0x29A6B90
NUMBER, NUMBER_END, STORE = 0x29A904C, 0x29A9062, 0x29A9231
COMMIT, COMMIT_END = 0x29A954E, 0x29A980F
CONTEXT, STATE, NEW, HASHES, VALUE = H + 0x1000, H + 0x4000, H + 0xC000, H + 0xD000, H + 0xE000
EVM = 0x1C78                                         # the EVM state inside the state
LATEST, SMALL, BIG = 0x1B40, 0x1EC8, 0x2278          # blocks inside the EVM state, 0x378 bytes each
SIZE, AT_NUMBER, AT_HASH = 0x378, 0x220, 0x309
NONE = 1 << 63
TOP = (1 << 64) - 1


class Unlock:
    """lock xadd [rbx + 0x6a8], rax: the release of the read lock, which X.decode lacks."""
    va, next, op, width, size = 0x2A3EC4B, 0x2A3EC54, "xadd", 8, 9


class Reached(Exception):
    pass


def until(m, end, *run):
    """Run up to `end`, which is not executed."""
    step = m.step

    def watched(row):
        if row.va == end:
            raise Reached
        return step(row)
    m.step = watched
    try:
        m.run(*run)
    except Reached:
        return
    require(False, f"{end:#x} not reached")


def reader(img, word, patches=None):
    m = V.machine(img, patches)
    mem = m.memory
    mem.put_bytes(CONTEXT, bytes(0xB28))
    mem.write(CONTEXT + 0x128, 4, 1_000_000_000)     # no lock profile
    mem.write(CONTEXT + 0xB00, 8, STATE)
    mem.write(STATE + EVM + LATEST + AT_NUMBER, 8, word)
    m.calls[0x5C842E0] = lambda m: m.regs.__setitem__(X.RAX, 5)

    def elapsed(m):                                  # the clock did not advance: 0 seconds
        mem.put_bytes(m.regs[X.RDI], b"\x01" + bytes(0x17))
    m.calls[0x5C84210] = elapsed
    step = m.step

    def with_xadd(row):
        if row is not Unlock:
            return step(row)
        old = mem.read(CONTEXT + 0x6A8, 8)
        mem.write(CONTEXT + 0x6A8, 8, old + m.regs[X.RAX])
        m.regs[X.RAX] = old
        m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
        return row.next
    require(bytes(m.read_code(Unlock.va, 9)) == bytes.fromhex("f0480fc183a8060000"), "xadd bytes")
    m.cache[Unlock.va], m.step = Unlock, with_xadd
    result = m.run(READER, {X.RDI: CONTEXT, X.RSI: VALUE})
    require(mem.read(CONTEXT + 0x6A8, 8) == 0, "lock released")
    return result


def number(img, latest, patches=None):
    m = V.machine(img, patches)
    m.memory.write(STATE + LATEST + AT_NUMBER, 8, latest)
    until(m, NUMBER_END, NUMBER, {X.R12: STATE})
    return m.regs[X.R12]


def commit(img, big, new_number, patches=None):
    """The commit of a new block into a state whose three kept blocks are filled with 1, 2 and 3."""
    m = V.machine(img, patches)
    mem = m.memory
    for at, fill in ((LATEST, 1), (SMALL, 2), (BIG, 3)):
        mem.put_bytes(STATE + at, bytes([fill]) * SIZE)
        mem.write(STATE + at, 8, 1)
    mem.write(STATE + 0x1E40, 8, 2)                  # the hash of the latest block is already known
    block = bytearray(b"\x09" * SIZE)
    block[AT_NUMBER:AT_NUMBER + 8] = new_number.to_bytes(8, "little")
    block[AT_HASH:AT_HASH + 32] = bytes(range(32))
    block[0x300:0x308] = (2).to_bytes(8, "little")
    log, slots = [], [0] * 0x260
    put = lambda at, value: slots.__setitem__(at // 8 - 1, value)
    put(0x48, big << 32)                             # the flag at rsp+0x4c
    put(0x400, VALUE + 0x100)

    def clone(m):
        mem.copy(m.regs[X.RDI], m.regs[X.RSI], SIZE)

    def entry(m):
        require(m.regs[X.RSI] == STATE + 0x1B20, "hash map")
        log.append(("insert", int.from_bytes(mem.bytes_at(m.regs[X.RDX], 32), "little")))

    def value(m):
        m.regs[X.RAX] = VALUE

    def split(m):
        require(m.regs[X.RSI] == STATE + 0x1B20, "hash map")
        log.append(("split", int.from_bytes(mem.bytes_at(m.regs[X.RDX], 32), "little")))
        mem.put_bytes(m.regs[X.RDI], bytes([7]) * 32)
    mem.write(STATE + 0x1B20, 8, NONE), mem.write(STATE + 0x1B28, 8, 0)
    for va, hook in ((0x2A1EC90, clone), (0x29E67D0, lambda m: None), (0x2DB4D10, entry),
                     (0x2422EB0, value), (0x2DD20C0, split), (0x2446970, lambda m: mem.put_bytes(m.regs[X.RDI], bytes(24)))):
        m.calls[va] = hook
    m.slot(HASHES + 0x20, lambda m: None)            # drop of the Bytes in a replaced block
    mem.write(HASHES + 0x20, 8, mem.statics[HASHES + 0x20])
    for at in (0x1B80, 0x1F08, 0x22B8):
        mem.write(STATE + at, 8, HASHES)
    before = {n: mem.bytes_at(STATE + at, SIZE) for n, at in (("small", SMALL), ("big", BIG))}
    # The new block is at rsp+0x450. The flag was loaded into ebp by the instruction at 0x29a956d.
    for i in range(0, SIZE, 8):
        put(0x450 + i, int.from_bytes(block[i:i + 8], "little"))
    until(m, COMMIT_END, COMMIT, {X.R14: STATE, X.R15: STATE + LATEST, X.RBX: STATE + 0x1E40, X.R13: NONE}, slots)
    kept = mem.bytes_at(STATE + LATEST, SIZE)
    require(kept == bytes(block), "the new block is the latest block")
    changed = [n for n, at in (("small", SMALL), ("big", BIG)) if mem.bytes_at(STATE + at, SIZE) != before[n]]
    for name in changed:
        require(mem.bytes_at(STATE + (BIG if name == "big" else SMALL), SIZE) == bytes(block), name)
    require(mem.bytes_at(VALUE, 32) == bytes(range(32)), "hash of the new block")
    require(mem.bytes_at(STATE + 0x1B20, 32) == bytes([7]) * 32, "split map kept")
    return changed, log


def main():
    img = X.load_image()
    print(f"Linux x86-64 node #115 {X.SHA256}")
    print(f"# eth_blockNumber: {READER:#x} returns the word at state+{EVM + LATEST + AT_NUMBER:#x}")
    for word in (0, 1, 21, 1 << 40, TOP):
        require(reader(img, word) == word, "head")
        print(f"{word} -> {word}")
    print("# direct calls of the two head functions")
    text = img.text_bytes()
    for target in (READER, 0x2A06710, 0x2A21C70):
        print(f"{target:#x}: {' '.join(hex(a) for a in calls(img, target, text))}")
    print(f"# number of a new block, stored at rsp+0xf78 = block+{AT_NUMBER:#x} ({STORE:#x})")
    row = X.decode(lambda va, n: img.blob[img.offset(va):img.offset(va) + n], STORE)
    require(row.op == "mov" and row.a[4] == 0xF78 and row.b[1] == X.R12, f"store {row.a} {row.b}")
    for latest in (0, 1, 20, TOP - 1, TOP):
        print(f"latest {latest} -> {number(img, latest)}")
    print("# commit of a new block: kept copies replaced, block-hash map")
    for big in (0, 1):
        for n in (1, 255, 256, 257, 1000):
            changed, log = commit(img, big, n)
            print(f"flag {big} number {n}: latest and {', '.join(changed)}; {log[0][0]} {log[0][1]}, {log[1][0]} at {log[1][1]}")
    print("# controls")
    for label, patches, same in (
        ("reader offset 0x39d8 -> 0x39d0", {0x2A3EC3D + 3: 0xD0}, lambda p: reader(img, 21, p) == 21),
        ("inc -> dec", {0x29A9054 + 2: 0xC8}, lambda p: number(img, 20, p) == 21),
        ("pruning distance 0x100 -> 0x200", {0x29A96EB + 3: 2}, lambda p: commit(img, 0, 1000, p)[1][1] == ("split", 744)),
    ):
        require(same(None), f"baseline {label}")
        try:
            held = same(patches)
        except (X.Halt, X.EvidenceError, E.X.Panicked):
            held = False
        require(not held, f"control {label}")
        print(f"control {label}: rejected")


def calls(img, target, text):
    """Every E8 call whose target is `target`."""
    base, code = text
    found, at = [], code.find(b"\xe8")
    while at >= 0:
        if base + at + 5 + int.from_bytes(code[at + 1:at + 5], "little", signed=True) == target:
            found.append(base + at)
        at = code.find(b"\xe8", at + 1)
    return found


if __name__ == "__main__":
    main()
