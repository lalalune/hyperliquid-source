"""Recover Main cap replies from #115 with a synthetic stored asset set."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPEC = importlib.util.spec_from_file_location(
    "dex_cap", HERE.parent / "RE-012-i11361-dex-refusals/verify.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
C.T.XADD += (0x2A4F0DA,)
C.ROUTES[31] = ("perpsAtOpenInterestCap", 0x2976211, 0x2968EB4, 0x297531C)
X = C.X
SETUP = C.setup
MEMCMP = 0x64DFB50


def compare(m):
    n = m.regs[X.RDX]
    left = m.memory.bytes_at(m.regs[X.RDI], n) if n else b""
    right = m.memory.bytes_at(m.regs[X.RSI], n) if n else b""
    diff = next((a - b for a, b in zip(left, right) if a != b), 0)
    m.regs[X.RAX] = diff & 0xFFFFFFFF


def replay(img, names, assets):
    def setup(run, index, dex, rows):
        SETUP(run, index, dex, rows)
        mem = run.m.memory
        mem.statics[MEMCMP] = 0xFEED1500
        run.m.slots[0xFEED1500] = compare
        row = C.D.ROWS
        vec, leaf = C.H + 0x50000, C.H + 0x68000
        mem.put_bytes(vec, bytes(32 * len(names)))
        mem.write(row, 8, len(names))
        mem.write(row + 8, 8, vec)
        mem.write(row + 16, 8, len(names))
        for i, name in enumerate(names):
            text = C.H + 0x71000 + 128 * i
            n = len(name.encode())
            C.require(n < 128, "market slot")
            mem.put_bytes(text, name.encode())
            for j, word in enumerate((n, text if n else 1, n)):
                mem.write(vec + 32 * i + j * 8, 8, word)
        C.require(run.read(row + 0x378) == C.D.I64_MIN, "Main niche")
        if assets:
            C.require(assets == sorted(set(assets)) and len(assets) <= 11, "one leaf")
            mem.put_bytes(leaf, bytes(0x68))
            for i, asset in enumerate(assets):
                mem.write(leaf + 8 + i * 8, 8, asset)
            mem.write(leaf + 0x62, 2, len(assets))
            mem.write(row + 0x3D0, 8, leaf)
            mem.write(row + 0x3E0, 8, len(assets))

    C.setup = setup
    try:
        result = C.interpret(img, 31, "")
    finally:
        C.setup = SETUP
    C.require(result[:5] == (True, 0x22, None, 3, 200), "unexpected reply")
    return result[5:]


def main():
    img = X.load_image(expected=TARGET)
    for slot, kind, _, sym in img.relocations():
        if slot == MEMCMP and kind == 6 and sym:
            off = img.named[".dynsym"]["offset"] + 24 * sym
            base = img.named[".dynstr"]["offset"]
            at = base + struct.unpack_from("<I", img.blob, off)[0]
            C.require(img.blob[at:at + 7] == b"memcmp\0", "comparator")
            break
    else:
        raise ValueError("missing memcmp binding")
    C.require(img.relative()[0x64E5A78] == 0x44883F0, "cap predicate")
    print("Linux x86-64 #115", TARGET, file=sys.stderr)
    cases = [([], []), (["ETH"], []), (["BTC"], [0]), (["ETH"], [1, 10000]),
             (["X", "X"], [0, 1]), (["", "a"], [0, 1]), (["é", 'Q"', "Z"], [0, 1, 2]),
             (["F", "B", "E", "D", "C", "A"], list(range(6))),
             (["Z", "A", "A", "B"], [1, 3, 4, 10000])]
    names = ["Z", "B", "A", "X", "B"]
    for mask in range(32):
        cases.append((names, [i for i in range(5) if mask & (1 << i)]))
    print("names_hex\tassets\tbody\tsteps")
    for names, assets in cases:
        body, steps = replay(img, names, assets)
        C.require(json.loads(body) == sorted({names[i] for i in assets if i < len(names)}), "set")
        print(",".join(n.encode().hex() or "-" for n in names),
              ",".join(map(str, assets)), body, steps, sep="\t")
    print("actual cases", len(cases), file=sys.stderr)
    # Keep the synthetic row unchanged and vary only membership or market order.
    for markets, ids in ((["A", "B"], [1]), (["A", "B"], [0]), (["B", "A"], [1])):
        actual, _ = replay(img, markets, ids)
        expected = '["B"]' if markets == ["A", "B"] and ids == [1] else '["A"]'
        C.require(actual == expected, "membership control")
        print("control", markets, ids, actual, file=sys.stderr)


if __name__ == "__main__":
    main()
