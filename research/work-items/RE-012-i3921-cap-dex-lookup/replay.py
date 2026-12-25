"""Static #115 slot 31 replay on synthetic registries with zero markets."""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOT = 31
NAME = "perpsAtOpenInterestCap"
BOUND = 0x2968EB4


def main():
    spec = importlib.util.spec_from_file_location(
        "cap_dex", HERE.parent / "RE-012-i11361-dex-refusals/verify.py")
    cap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cap)
    img = cap.X.load_image(expected=TARGET)
    cap.T.XADD += (0x2A4F0DA,)
    cap.ROUTES[SLOT] = (NAME, 0x2976211, BOUND, 0x297531C)
    desc = 0x643A9E0 + 16 * SLOT
    slots = img.relative()
    pos = img.offset(slots[desc])
    length, = struct.unpack_from("<Q", img.blob, img.offset(desc + 8))
    cap.require(img.blob[pos:pos + length] == NAME.encode(), "slot name")
    print("Linux x86-64 node #115", TARGET, SLOT, NAME)
    for loc, target in ((0x6443450 + 24, 0x29820D0), (0x6442DC0 + 24, 0x2979F50),
                        (0x64E6A68, 0x446AF70)):
        cap.require(slots[loc] == target, "poll or lookup slot")
        print(f"slot {loc:#x} -> {target:#x}")
    for va in (0x2976211, BOUND, 0x2A4EB83, 0x2A4ED10, 0x2975315, 0x297531C, 0x297532C):
        pos = img.offset(va)
        ins = next(cap.T.cs.disasm(img.blob[pos:pos+15], va))
        print(hex(va), ins.bytes.hex(), ins.mnemonic, ins.op_str)
    print("registry case bytes lookup service error reply status body steps")
    cases = [("main", ""), ("named", "ABC"), ("case", "abc"), ("prefix", "AB"),
             ("all", "ALL_DEXS"), ("hundred", "x"*100), ("long", "x"*101),
             ("utf100", "é"*50), ("utf101", "é"*50+"a")]
    for label, rows in (("Main", (None,)), ("Main+ABC", (None, b"ABC"))):
        for case, name in cases:
            size = len(name.encode())
            ans = cap.interpret(img, SLOT, name, rows=rows)
            ok = not name or (name == "ABC" and len(rows) == 2)
            expected = ((True, 0x22, None, 3, 200, "[]") if ok else
                        (size <= 100, 0x39, 0x158 if size > 100 else 0x156, 4, 500, "null"))
            cap.require(ans[:-1] == expected, f"{label} {case}: {ans}")
            lookup, service, err, tag, status, body, steps = ans
            print(label, case, size, int(lookup), hex(service), hex(err) if err else "-", tag, status, body, steps)
    # The overlay changes only the synthetic machine's two immediate operands.
    changed = cap.interpret(img, SLOT, "x"*101, patches={BOUND + 3: 0x66})
    cap.require(changed[0] and changed[2] == 0x156, "bound control")
    print("bound control", changed)
    changed = cap.interpret(img, SLOT, "ABC", patches={0x2E4082C: 0xF5})
    cap.require(changed[4:6] == (501, "null"), "status control")
    print("status control", changed)


if __name__ == "__main__":
    main()
