"""RE-008 #3926. Run from repository root. No target execution."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# ELF VAs of FDE record, CIE and exclusive code end, from node-115-fde.tsv.
FRAMES = {
    0x2af7150: (0x117caa8, 0x103d604, 0x2af77ee),
    0x26a7880: (0xd4057c, 0xca6ed8, 0x26a79d4),
    0x2387b20: (0x10fff38, 0x103d604, 0x2387d36),
    0x2e35350: (0xd989b8, 0xca6ed8, 0x2e354ea),
}
SPANS = [(0x2af7463, 0x2af74ee), (0x26a7880, 0x26a79d4),
         (0x2387b20, 0x2387b2a), (0x2387b63, 0x2387b67)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def read_frames(elf):
    eh = elf.get_section_by_name(".eh_frame")
    code = elf.get_section_by_name(".text")

    def read(section, va, size):
        delta = va - section["sh_addr"]
        require(0 <= delta <= section["sh_size"] - size, hex(va))
        elf.stream.seek(section["sh_offset"] + delta)
        return elf.stream.read(size)

    frames = {}
    for start, (fde, cie, end) in FRAMES.items():
        length, back, disp, size = struct.unpack("<IIiI", read(eh, fde, 16))
        require(length >= 12 and fde + 4 - back == cie, "CIE link")
        require(read(eh, cie + 4, 4) == bytes(4), "CIE marker")
        require(fde + 8 + disp == start and start + size == end, "FDE range")
        frames[start] = read(code, start, size)
        print(f"FDE {fde:#x} [{start:#x},{end:#x}) bytes={size} sha256={sha256(frames[start]).hexdigest()}")
    return frames


def decode(frames):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = {}
    for start, body in frames.items():
        ins = {i.address: i for i in md.disasm(body, start)}
        require(sum(i.size for i in ins.values()) == len(body), "short decode")
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if start <= dest < start + len(body):
                    require(dest in ins, "branch into instruction")
        result.update(ins)
    return result


def check(ins):
    anchors = {
        0x2af746e: "je 0x2af74ee",
        0x2af7481: "je 0x2af74da",
        0x2af74c6: "call 0x26a7880",
        0x2af74cb: "test al, al",
        0x2af74cd: "cmovle r15, rbp",
        0x2af74d1: "add rbp, 0x40",
        0x2af74d8: "jne 0x2af74b0",
        0x2af74e2: "mov qword ptr [rbx + 0x2d8], rax",
        0x26a789d: "seta al",
        0x26a78a5: "jne 0x26a78b8",
        0x26a78af: "call 0x2e35350",
        0x26a78b6: "je 0x26a78c7",
        0x26a78d1: "je 0x26a78f1",
        0x26a7983: "call 0x2387b20",
        0x26a798e: "call 0x2387b20",
        0x26a79a0: "mov edx, 0x14",
        0x26a79a8: "call r12",
        0x26a79ad: "je 0x26a7980",
        0x2387b28: "je 0x2387b63",
    }
    for va, expected in anchors.items():
        i = ins[va]
        require(i.mnemonic + " " + i.op_str == expected, hex(va))
    load = ins[0x26a7971]
    require(load.address + load.size + load.disp == 0x64dfb50, "memcmp slot")


def differential():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="work") as temp:
        args = []
        for name, src, edition in [
            ("node115_execution_order", "src/node115-execution-order/lib.rs", "2021"),
            ("node115_execution_row_selector", "src/node115-execution-projection/row-selector/src/lib.rs", "2024"),
        ]:
            lib = Path(temp) / f"lib{name}.rlib"
            subprocess.run(rust + ["--edition", edition, "--crate-name", name,
                                   "--crate-type=rlib", "-O", src, "-o", lib], check=True)
            args.extend(["--extern", f"{name}={lib}"])
        exe = Path(temp) / "check"
        subprocess.run(rust + ["--edition=2024", "-O", HERE / "check.rs", *args, "-o", exe], check=True)
        print(subprocess.check_output([exe], text=True).strip())


def main():
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, "wrong target")
    print("RE-008 #3926 node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with NODE.open("rb") as stream:
        frames = read_frames(ELFFile(stream))
    rel = subprocess.check_output(["objdump", "-R", NODE], text=True)
    slot = next(line for line in rel.splitlines() if line.startswith("00000000064dfb50 "))
    require("R_X86_64_GLOB_DAT" in slot and "memcmp@" in slot, "import")
    print(slot)
    ins = decode(frames)
    check(ins)
    for lo, hi in SPANS:
        while lo < hi:
            i = ins[lo]
            print(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            lo += i.size
        require(lo == hi, "span end")
    for va, offset, replacement in [(0x2af74cd, 2, 0x4c), (0x2af74e2, 3, 0xd0),
                                    (0x26a78a5, 0, 0x74), (0x26a78d1, 0, 0x75),
                                    (0x26a79a0, 1, 19), (0x2387b28, 0, 0x75)]:
        start = next(a for a, body in frames.items() if a <= va < a + len(body))
        mutant = bytearray(frames[start])
        mutant[va - start + offset] = replacement
        changed = decode({**frames, start: bytes(mutant)})
        try:
            check(changed)
        except ValueError as err:
            require(str(err) == hex(va), "unrelated rejection")
            print("rejected", hex(va), changed[va].mnemonic, changed[va].op_str)
        else:
            raise ValueError("accepted corruption")
    differential()


if __name__ == "__main__":
    main()
