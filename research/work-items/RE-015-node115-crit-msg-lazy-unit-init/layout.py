"""RE-015 / issue 3909: the LazyLock static whose fn() -> T initializer is the 1-byte ret 0x150c010.

Static read only. Prints, for node 115 (and for a harness binary given as argv[1] with its slot and force range): the
static first word with its RELATIVE relocation, the Once state word, and the normalized force sequence.
"""
import io
import re
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/fde_extents.py").exists())
HEX = re.compile("0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f]+|(?<![0-9a-zA-Z_])[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+(?![0-9a-zA-Z_])")


def facts(path, slot, force_start, force_end):
    data = Path(path).read_bytes()
    elf = ELFFile(io.BytesIO(data))
    rel = dict((r["r_offset"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations())
    sec = next(s for s in elf.iter_sections() if s["sh_addr"] <= slot < s["sh_addr"] + s["sh_size"])
    off = slot - sec["sh_addr"] + sec["sh_offset"]
    init = rel[slot]
    tsec = elf.get_section_by_name(".text")
    code = data[init - tsec["sh_addr"] + tsec["sh_offset"]:][:1]
    print("static %s %s: word0 RELATIVE -> %s (first byte %s), once state %d" % (
        hex(slot), sec.name, hex(init), code.hex(), struct.unpack_from("<I", data, off + 8)[0]))
    out = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "--start-address=%d" % force_start,
                          "--stop-address=%d" % force_end, str(path)], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split(":" + chr(9), 1)
        if len(parts) == 2 and parts[0].strip() and all(c in "0123456789abcdef" for c in parts[0].strip()):
            print("  force: " + " ".join(HEX.sub("X", parts[1].split(chr(35))[0]).split()))


def crit_strings(start, end):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for x in md.disasm(data[start - 0x1000:end - 0x1000], start):
        if x.mnemonic == "lea" and "rip" in x.op_str:
            t = x.address + x.size + x.disp
            if 0x400000 <= t < 0x1400000 and b"crit" in data[t:t + 40]:
                print("  %s lea %s: %r" % (hex(x.address), hex(t), data[t:t + 40].split(bytes(1))[0]))


print("crit_msg strings referenced by the forcing function 0x150ad00..0x150b305 of node 115:")
crit_strings(0x150ad00, 0x150b305)


facts(ROOT / "artifacts/node/115/hl-node", 0x64efe38, 0x150b21a, 0x150b25b)
if __name__ == "__main__" and len(sys.argv) > 4:
    facts(sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16), int(sys.argv[4], 16))
