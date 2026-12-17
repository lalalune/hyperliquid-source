"""Run from the repository root. Only the freshly compiled Rust probe runs."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = 0x2e7a850
WRITER = 0x2e77070
STORE = 0x2e7b9eb
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def body(elf, record, start, size):
    eh = elf.get_section_by_name(".eh_frame")
    data = eh.data()
    off = record - eh["sh_addr"]
    length, back, delta, extent = struct.unpack_from("<IIiI", data, off)
    cie = off + 4 - back
    # zR, one augmentation byte, signed four-byte PC-relative initial location.
    check(cie == 0 and data[8:17] == bytes.fromhex("017a5200017810011b"), "CIE")
    check(12 <= length <= len(data) - off - 4 and
          (record + 8 + delta, extent) == (start, size), "FDE")
    section = elf.get_section_by_name(".text")
    i = start - section["sh_addr"]
    raw = section.data()[i:i + size]
    print(f"FDE {record:#x} {start:#x}+{extent} sha256={hashlib.sha256(raw).hexdigest()}")
    return raw


def decode(raw, start):
    ins = {i.address: i for i in decoder.disasm(raw, start)}
    check(sum(i.size for i in ins.values()) == len(raw), "incomplete decode")
    return ins


def show(ins, lo, end):
    while lo < end:
        i = ins[lo]
        print(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        lo += i.size
    check(lo == end, "instruction boundary")


def suffix(raw, verbose=False):
    c = decode(raw, CALLER)
    if verbose:
        for span in [(0x2e7b132, 0x2e7b149), (0x2e7b9bb, 0x2e7b9fe),
                     (0x2e7bbe9, 0x2e7bc0b)]:
            show(c, *span)
    for pc, op, dest in [(0x2e7b143, "je", 0x2e7b9bb),
                         (0x2e7b9ca, "call", WRITER),
                         (0x2e7b9e1, "jbe", 0x2e7bbe9),
                         (0x2e7bbf9, "call", 0x2e8dbe0),
                         (0x2e7bc06, "jmp", 0x2e7b9e7)]:
        i = c[pc]
        check(i.mnemonic == op and i.operands[0].imm == dest and dest in
              (set(c) | {WRITER, 0x2e8dbe0}), f"edge {pc:x}")
    check(c[0x2e7b9dd].op_str == "rax, 1", "reserve threshold")
    check(c[0x2e7bbe9].op_str == "edx, 2", "reserve size")
    store = c[STORE]
    check(store.mnemonic == "mov" and store.op_str.startswith("word ptr [rax + rsi],"),
          "store destination")
    value = store.operands[1].imm.to_bytes(2, "little")
    check(value == b"\r\n", "terminator")
    check(c[0x2e7b9f1].bytes.hex() == "4883471002", "length increment")
    return value


def compare(value):
    with tempfile.TemporaryDirectory(dir="work") as temp:
        lib = Path(temp) / "libnode115_http_header_writer.rlib"
        exe = Path(temp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_http_header_writer",
                               "src/node115-http-header-writer/src/lib.rs", "-o", lib], check=True)
        block = Path(temp) / "libnode115_http_header_block.rlib"
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_http_header_block",
                               "src/node115-http-header-writer/block/src/lib.rs", "--extern",
                               f"node115_http_header_writer={lib}", "-o", block], check=True)
        subprocess.run(rust + [PACKET / "probe.rs", "--extern",
                               f"node115_http_header_writer={lib}", "--extern",
                               f"node115_http_header_block={block}", "-L", temp, "-o", exe], check=True)
        rows = subprocess.check_output([exe], text=True).splitlines()
    check(len(rows) == 8, "probe count")
    for k in range(0, 8, 2):
        lines, block = map(bytes.fromhex, rows[k:k + 2])
        print(f"groups={k//4} title={k//2%2} lines={lines.hex()} block={block.hex()}")
        check(block == lines + value, "Rust vs target store")


def main():
    print("RE-012 #3911 node115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with NODE.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "artifact")
        elf = ELFFile(f)
        caller = body(elf, 0xd9c3d0, CALLER, 5470)
        writer = decode(body(elf, 0xd9c2e8, WRITER, 2238), WRITER)
    show(writer, WRITER, 0x2e7709f)
    show(writer, 0x2e77874, 0x2e77886)
    check(writer[0x2e77099].mnemonic == "je" and
          writer[0x2e77099].operands[0].imm == 0x2e77874 and
          writer[0x2e77885].mnemonic == "ret", "empty return")
    compare(suffix(caller, True))
    for pc, reason in [(STORE + 5, "terminator"), (0x2e7b9e0, "reserve threshold"),
                       (0x2e7b9cb, "edge 2e7b9ca")]:
        bad = bytearray(caller)
        bad[pc - CALLER] ^= 1
        try:
            suffix(bytes(bad))
        except ValueError as error:
            check(str(error) == reason, "wrong rejection")
            print(f"rejected xor 1 at {pc:#x}: {reason}")
        else:
            raise ValueError("accepted corrupt caller")
    print("PASS")


if __name__ == "__main__":
    main()
