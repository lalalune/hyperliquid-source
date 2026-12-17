"""Print the dispatcher arms that show the result layout used by the zero-set handlers (read-only disassembly)."""
import importlib.util
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("zero_set_115", HERE / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
RANGES = [
    (0x4d90ba0, 0x4d90bc5, "dispatch on the action tag (niche base 0x86)"),
    (0x4d90be1, 0x4d90bf3, "arm: Ok(variant 0), tag only"),
    (0x4d90bf3, 0x4d90c15, "arm: Ok(variant 1, empty BTreeSet: root None, length 0)"),
    (0x4d90cad, 0x4d90ccf, "arms: call 0x532fb80 / 0x532eb50 with rsi = payload (+8)"),
]


def main():
    image = v.d.read_target(v.d.NODE.read_bytes())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, what in RANGES:
        pos = image.offset(start)
        print("%#x..%#x %s" % (start, end, what))
        for i in md.disasm(bytes(image.blob[pos:pos + end - start]), start):
            print("  %#x %s %s" % (i.address, i.mnemonic, i.op_str))


if __name__ == "__main__":
    main()
