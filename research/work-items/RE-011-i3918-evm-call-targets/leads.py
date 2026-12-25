"""Location files and named strings referenced by the four unregistered call targets without an RE-001 owner.

Reads artifacts/node/115/hl-node as data (never run). For each target extent, takes the RIP-relative operands from
RE-001 decode.load() (capstone) and prints (a) every panic Location in .data.rel.ro whose file pointer is an
R_X86_64_RELATIVE addend (file path, line, column) and (b) every .rodata operand that starts a printable run of at
least 8 bytes (up to 48 bytes). Usage: python3 leads.py
"""
import struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
import decode

TARGETS = [0x38f74f0, 0x432adb0, 0x3fbb420, 0x3bee3a0, 0x42100c0]


def main():
    fs = dict((f[0], f) for f in decode.load())
    data = ELF.read_bytes()
    with ELF.open("rb") as fh:
        elf = ELFFile(fh)
        segs = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        secs = dict((n, (elf.get_section_by_name(n)["sh_addr"], elf.get_section_by_name(n)["sh_size"]))
                    for n in (".rodata", ".data.rel.ro"))
        rela = dict((r["r_offset"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                    if r["r_info_type"] == 8)

    def rd(va, n):
        for v, sz, off in segs:
            if v <= va < v + sz:
                return data[off + va - v:off + va - v + n]
        return b""

    def inside(name, va):
        lo, sz = secs[name]
        return lo <= va < lo + sz

    for t in TARGETS:
        f = fs[t]
        print("%s size %d" % (hex(t), f[1] - f[0]))
        seen = set()
        for at, kind, to in f[5]:
            if to in seen:
                continue
            seen.add(to)
            if inside(".data.rel.ro", to) and to in rela:
                n, line, col = struct.unpack("<QII", rd(to + 8, 16))
                path = rd(rela[to], n) if 0 < n < 256 else b""
                if path.endswith(b".rs"):
                    print("  location %s %s:%d:%d" % (hex(to), path.decode(), line, col))
            elif inside(".rodata", to):
                b = rd(to, 48)
                run = len(b) - len(b.lstrip(bytes(range(32, 127))))
                if run >= 8:
                    print("  string %s %r" % (hex(to), b[:run].decode()))


if __name__ == "__main__":
    main()
