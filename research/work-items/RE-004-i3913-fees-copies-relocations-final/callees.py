#!/usr/bin/env python3
"""callees.py: are the differing callees of the four windows other compiled copies of the callees of their source windows?

Reads both callees of each pair in #115 and compares what the type decides: memory offsets from the argument, sizes given to the
allocator, JSON keys, panic Locations. Prints one line per pair and fails if a pair disagrees. The target is never run.
"""
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_MEM

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import fees_credit_distribution_115 as reader  # noqa: E402

FREE = 0x64df4a0
# (callee of the source window, callee of the copy, what is compared)
PAIRS = [(0x18a1220, 0x23136f0, "drop"), (0x5b1f110, 0x23136f0, "drop"), (0x18a1220, 0x3029240, "drop"),
         (0x4851ed0, 0x187d180, "code"), (0x4851ed0, 0x1d961f0, "code"), (0x487e6f0, 0x18aa740, "code"), (0x487e6f0, 0x1db80f0, "code"),
         (0x1a03ff0, 0x32e36c0, "code"), (0x189f500, 0x30273d0, "error"), (0x1882570, 0x3009a80, "error"),
         (0x189e140, 0x3025e80, "io"), (0x5497eb0, 0x3c1ba40, "json")]


class Function:
    def __init__(self, image, frames, start):
        frame = frames.range_of(start)
        assert frame["start"] == start, hex(start)
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        decoder.detail = True
        self.start, self.size, self.code, self.refs, self.items = start, frame["end"] - start, [], [], []
        for i in decoder.disasm(image.read(start, self.size), start):
            if "nop" in i.mnemonic:
                continue
            text = i.op_str
            if (i.mnemonic[0] == "j" or i.mnemonic == "call") and text.startswith("0x"):
                to = int(text, 16)
                text = "+%#x" % (to - start) if start <= to < start + self.size else "outside"
                if text == "outside":
                    self.refs.append(to)
            elif "rip" in text:
                self.refs.append(i.address + i.size + next(o for o in i.operands if o.type == X86_OP_MEM).mem.disp)
                text = re.sub(r"\[rip[^\]]*\]", "[rip]", text)
            self.items.append(i)
            self.code.append(i.mnemonic + " " + text)

    def dropped(self):
        """Offsets of the value that are read, and the row sizes: what a drop of two maps takes from their type."""
        joined = "\n".join(self.code)
        assert self.refs.count(FREE) == 2, hex(self.start)
        offsets = {int(x, 16) for x in re.findall(r"\[(?:rbx|rdi) \+ (0x[0-9a-f]+)\]", joined)}
        return sorted(offsets & {0x80, 0x88, 0xa0, 0xa8}), "shl rsi, 5" in joined, "imul rsi, rax, 0x38" in joined

    def keys(self, image):
        """One-byte JSON keys, each loaded by a lea next to a length of 1, in address order; and the panic Location."""
        out = []
        for n, i in enumerate(self.items):
            if i.mnemonic == "lea" and "rip" in i.op_str and any(re.fullmatch(r"mov e[a-z]+, 1", c) for c in self.code[n:n + 3]):
                at = i.address + i.size + i.operands[1].mem.disp
                out.append(image.read(at, 1).decode())
        places = []
        for at in self.refs:
            try:
                size, line, column = struct.unpack("<QII", image.read(at + 8, 16))
                path = image.read(image.relative(at), size) if size < 200 else b""
            except Exception:
                continue
            if path.endswith(b".rs"):
                places.append((path.decode().rsplit("/", 3)[-3:], line, column))
        return out, places


def main():
    image = reader.Image((ROOT / reader.BINARY).read_bytes())
    frames = reader.Fdes(image)
    for a, b, kind in PAIRS:
        x, y = Function(image, frames, a), Function(image, frames, b)
        if kind == "code":
            same = x.code == y.code
            note = "%d instructions, equal but for what they reach" % len(x.code)
        elif kind == "error":  # the first copy passes the word of the io::Error, the second its address
            other = [(c, d) for c, d in zip(x.code, y.code) if c != d]
            at = {("mov rdi, qword ptr [rdi + %s]" % n, "add rdi, %s" % n) for n in ("8", "0x28")}
            same, note = len(x.code) == len(y.code) and len(other) == 1 and other[0] in at, "%d instructions, equal but for `%s` / `%s`" % (len(x.code), *other[0])
        elif kind == "io":
            same = x.refs == y.refs and "mov eax, edi" in x.code[:7] and "mov rax, qword ptr [rdi]" in y.code[:7]
            note = "the word by value and by address, then the same tag tests and frees"
        elif kind == "drop":
            same, note = x.dropped() == y.dropped() == ([0x80, 0x88, 0xa0, 0xa8], True, True), "maps at +0x80 and +0xa0, rows of 32 and 56 bytes"
        else:
            same, note = x.keys(image) == y.keys(image) and len(x.keys(image)[0]) == 3, "keys and Location %s" % (x.keys(image),)
        print("%#x (%d bytes) and %#x (%d bytes): %s" % (a, x.size, b, y.size, note if same else "DIFFER %s %s" % (x.keys(image), y.keys(image))))
        if not same:
            sys.exit("the pair differs")


if __name__ == "__main__":
    main()
