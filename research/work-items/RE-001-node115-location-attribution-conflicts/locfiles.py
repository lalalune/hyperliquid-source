"""Source files of the core::panic::Location structs a node #115 function references (static decode only).

A RIP-relative operand that lands on an R_X86_64_RELATIVE slot in .data.rel.ro whose target is a
(ptr, len) pair naming a .rs path is taken as a Location file. The binary is read as data, never run.
"""
import re, struct, subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
BIN = "artifacts/node/115/hl-node"
RIP = re.compile(r"\[rip ([+-]) 0x([0-9a-f]+)\]")


class Image:
    def __init__(self):
        path = str(ROOT / BIN)
        self.b = (ROOT / BIN).read_bytes()
        self.sh = []
        for line in subprocess.run(["readelf", "-SW", path], capture_output=True, text=True, check=True).stdout.splitlines():
            p = line.replace("[ ", "[").split()
            try:
                self.sh.append((int(p[3], 16), int(p[4], 16), int(p[5], 16)))
            except (IndexError, ValueError):
                pass
        self.rela = {}
        for line in subprocess.run(["readelf", "-rW", path], capture_output=True, text=True, check=True).stdout.splitlines():
            p = line.split()
            if len(p) >= 4 and "R_X86_64_RELATIVE" in line:
                self.rela[int(p[0], 16)] = int(p[-1], 16)
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)

    def off(self, va):
        for a, o, s in self.sh:
            if a and a <= va < a + s:
                return va - a + o
        return None

    def files(self, start, end):
        out = set()
        for i in self.md.disasm(self.b[self.off(start):self.off(start) + end - start], start):
            m = RIP.search(i.op_str)
            if not m:
                continue
            t = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            if t not in self.rela:
                continue
            o, ot = self.off(self.rela[t]), self.off(t)
            if ot is None or ot + 16 > len(self.b):
                continue
            n = struct.unpack("<Q", self.b[ot + 8:ot + 16])[0]
            if o is not None and 0 < n < 256 and o + n <= len(self.b) and self.b[o:o + n].endswith(b".rs"):
                out.add(self.b[o:o + n].decode())
        return sorted(out)
