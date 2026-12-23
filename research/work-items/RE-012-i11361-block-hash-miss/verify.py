#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: what BLOCKHASH gives for a block whose hash node #115 did not keep.

Interprets both copies of the opcode (0x2995350, 0x29951e0) down to the block-hash provider
0x43c8b20 and the Keccak code below it. The pinned ELF is read as data and never executed.
"""
import argparse
import importlib.util
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "estimate_gas_search", HERE.parent / "RE-012-i11361-estimate-gas-search" / "verify.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
V, X, H, require = E.V, E.X, E.H, E.require

COPIES = {"cached": 0x2995350, "direct": 0x29951E0}
PROVIDER = 0x43C8B20
VALUES, PADDING = 0x43C8B9C, 0x43C8E23
FRAME, HOST, STACK, STATE, ROWS, CACHE = (H + n for n in (0x1000, 0x2000, 0x3000, 0x4000, 0x8000, 0xA000))
CONTROL, TEXT = H + 0xB000, H + 0xC000
NONE = 1 << 63
TOP = (1 << 64) - 1


def kept(number):
    return bytes([number & 0xFF ^ 0xA5]) * 32


def blockhash(img, copy, current, operand, numbers, tree=False, patches=None):
    """The word that opcode `copy` leaves on the stack, and how often it asked the provider."""
    m = V.machine(img, patches)
    mem = m.memory
    m.real, mem.relocated, m.step_limit = V.Everything(m), True, 10 ** 6
    asked = []
    m.slot(0x64DF480, lambda m: m.regs.__setitem__(X.RAX, TEXT))      # malloc of the decimal text
    m.slot(0x64DF4A0, lambda m: require(m.regs[X.RDI] == TEXT, "sdallocx"))
    step = m.step

    def watched(row):
        if row.va == PROVIDER:
            asked.append(m.regs[X.RDX])
        return step(row)
    m.step = watched
    mem.put_bytes(STACK, operand.to_bytes(32, "little"))
    mem.write(FRAME + 0x28, 8, STACK), mem.write(FRAME + 0x30, 8, 1)
    mem.put_bytes(HOST + 0x30, current.to_bytes(32, "little"))
    if tree:                                         # one B-tree leaf: keys, then the values at +0x160
        mem.write(STATE + 0x1B20, 8, NONE)
        mem.write(STATE + 0x1B28, 8, ROWS if numbers else 0)
        mem.write(STATE + 0x1B30, 8, 0), mem.write(STATE + 0x1B38, 8, len(numbers))
        for i, n in enumerate(numbers):
            mem.put_bytes(ROWS + 32 * i, n.to_bytes(32, "little"))
            mem.put_bytes(ROWS + 0x160 + 32 * i, kept(n))
        mem.write(ROWS + 0x2CA, 2, len(numbers))
    else:                                            # a ring of 64-byte rows
        for at, word in ((0, 8), (8, ROWS), (0x10, 0), (0x18, len(numbers))):
            mem.write(STATE + 0x1B20 + at, 8, word)
        for i, n in enumerate(numbers):
            mem.put_bytes(ROWS + 64 * i, n.to_bytes(32, "little") + kept(n))
    if copy == "cached":                             # an empty table with room for 14 rows
        mem.put_bytes(CONTROL, b"\xff" * 32)
        for at, word in ((0x68, CONTROL), (0x70, 15), (0x78, 14), (0x80, 0), (0x88, 0x1234), (0x90, STATE)):
            mem.write(CACHE + at, 8, word)
        mem.write(HOST + 0x398, 8, CACHE)
    else:
        mem.write(HOST + 0x398, 8, STATE)
    result = m.run(COPIES[copy], {X.RDI: FRAME, X.RSI: HOST})
    require(result & 0xFF == 0, "status")
    return int.from_bytes(mem.bytes_at(STACK, 32), "little").to_bytes(32, "big"), asked


def grid():
    """(NUMBER, operand) pairs around both ends of the window."""
    for current in (0, 1, 2, 10, 11, 256, 257, 258, 1000, 10 ** 10, 1 << 63, TOP):
        near = (current - 1, current - 2, current - 255, current - 256, current - 257, 0, current, current + 1)
        for operand in sorted({n for n in near if 0 <= n <= TOP}):
            yield current, operand


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write vectors.tsv instead of comparing it")
    write = parser.parse_args().write
    img = X.load_image()
    print(f"Linux x86-64 node #115 {X.SHA256}")
    lines, asked_for = ["number\toperand\tword"], 0
    for current, operand in grid():
        results = [blockhash(img, copy, current, operand, [], tree) for copy in COPIES for tree in (False, True)]
        require(all(r == results[0] for r in results), "all copies and both map layouts agree")
        word, asked = results[0]
        inside = operand < current <= operand + 256
        require(asked == ([operand] if inside else []), "the provider is asked inside the window only")
        require(inside or word == bytes(32), "zero outside the window")
        require(not inside or word != bytes(32), "never zero inside the window")
        asked_for += inside
        lines.append(f"{current}\t{operand}\t{word.hex()}")
    text = "\n".join(lines) + "\n"
    path = HERE / "vectors.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "vectors.tsv")
    print(f"# no hash kept: {len(lines) - 1} pairs, {asked_for} inside the window, 2 copies x 2 map layouts, equal vectors.tsv")
    print("# hashes kept for 6, 7 and 8; NUMBER 20")
    for operand in (5, 6, 7, 8, 9):
        for copy in COPIES:
            for tree in (False, True):
                word, _ = blockhash(img, copy, 20, operand, [6, 7, 8], tree)
                require((word == kept(operand)) == (operand in (6, 7, 8)), "kept hash")
        print(f"BLOCKHASH({operand}) = {word.hex()}")
    print("# a stack word above 64 bits, NUMBER one above it")
    word, asked = blockhash(img, "direct", (1 << 64) + 6, (1 << 64) + 5, [])
    print(f"asks for {asked[0]}: {word.hex()}")
    print("# controls")
    for label, patches, args in (
        ("window 0x101 -> 0x102", {0x29952BE + 3: 0x02}, (1000, 743, [])),
        ("Keccak padding 0x01 -> 0x06", {PADDING + 8: 0x06}, (1000, 999, [])),
        ("value offset 0x160 -> 0x140", {VALUES + 2: 0x40}, (1000, 999, [998, 999])),
    ):
        good = blockhash(img, "direct", *args, tree=True)
        try:
            held = blockhash(img, "direct", *args, tree=True, patches=patches) == good
        except (X.Halt, X.EvidenceError, X.Panicked):
            held = False
        require(not held, f"control {label}")
        print(f"control {label}: rejected")


if __name__ == "__main__":
    main()
