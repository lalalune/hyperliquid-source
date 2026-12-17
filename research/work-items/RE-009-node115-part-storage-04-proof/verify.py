"""Run at repository root. Only the independent Rust probe is executed."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# start -> (pc-relative signed dword FDE, range, external jump destinations)
WINDOWS = {
    0x6167d00: (0x1019fb4, 200, set()),
    0x6167f50: (0x140e718, 364, {0x6167f28}),
    0x61c7e30: (0x141345c, 390, {0x61c7e16}),
    0x61c7da0: (0x101e438, 18, set()),
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(condition, label):
    if not condition:
        raise ValueError(label)


def extract():
    ins = {}
    with open("artifacts/node/115/hl-node", "rb") as f:
        check(sha256(f.read()).hexdigest() == TARGET, "digest")
        print("RE-009 #115", TARGET)
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame")
        text = elf.get_section_by_name(".text")
        for start, (fde, size, exits) in WINDOWS.items():
            f.seek(eh["sh_offset"] + fde - eh["sh_addr"])
            length, cie, rel, span = struct.unpack("<IIiI", f.read(16))
            check(length >= 12 and fde + 4 - cie in (0xca6ed8, 0x13d7108)
                  and fde + 8 + rel == start and span == size, "FDE")
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            data = f.read(size)
            block = {i.address: i for i in md.disasm(data, start)}
            check(sum(i.size for i in block.values()) == size, "decode")
            dest = {i.operands[0].imm for i in block.values() if i.group(cs.CS_GRP_JUMP)}
            check(dest - block.keys() == exits, "branch boundaries")
            print(f"FDE {fde:x} {start:x}+{size} {sha256(data).hexdigest()}")
            ins.update(block)
    return ins


def digit_table(ins):
    a, b, cmp, select = [ins[v] for v in (0x61c7da4, 0x61c7da7, 0x61c7daa, 0x61c7dae)]
    check(a.mnemonic == b.mnemonic == "lea" and a.op_str.startswith("edx, [rdi + ")
          and b.op_str.startswith("eax, [rdi + ") and cmp.mnemonic == "cmp"
          and cmp.op_str.startswith("dil, ") and select.mnemonic == "cmovbe"
          and select.op_str == "eax, edx", "digit instructions")
    result = bytes(n + (a if n <= cmp.operands[1].imm else b).operands[1].mem.disp
                   for n in range(16))
    check(result == b"0123456789ABCDEF", "wrong digit alphabet")
    return result


def compare(ins, digits):
    # Independent arithmetic grouping using both observed loop shifts and masks.
    def field(n, shift, mask):
        radix = 1 << ins[shift].operands[1].imm
        flag = ins[mask].operands[1].imm & 255
        width = max(1, (n.bit_length() + 6) // 7)
        return bytes((n // radix**k) % radix + (flag if k + 1 < width else 0)
                     for k in range(width))

    values = [0, 1, 2**64 - 1] + [2**n + d for n in range(7, 64, 7) for d in (-1, 0)]
    pairs = sorted({(x, y) for x in values for y in values} | {(x, 0) for x in range(256)})
    source = "".join(f"{x} {y}\n" for x, y in pairs).encode()
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = tmp + "/libcodec.rlib"
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_block_handle_codec",
                              "src/node115-block-handle-codec/src/lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [str(Path(__file__).with_name("probe.rs")), "--extern",
                              "node115_block_handle_codec=" + lib, "-o", tmp + "/probe"], check=True)
        output = subprocess.check_output([tmp + "/probe"], input=source)
    pos = 0
    seen, lengths = set(), set()
    for x, y in pairs:
        raw = field(x, 0x6167d36, 0x6167d3a) + field(y, 0x6167d5e, 0x6167d62)
        formatted = bytes(digits[n] for v in raw for n in (v >> ins[0x61c7ef1].operands[1].imm,
                                                          v & ins[0x61c7e8f].operands[1].imm))
        for expected in (raw, formatted):
            size = output[pos]
            check(output[pos+1:pos+1+size] == expected, (x, y, expected))
            pos += size + 1
        seen.update(raw)
        if (len(raw) in (2, 15, 16, 20) and len(raw) not in lengths) or (x, y) == (255, 0):
            print(x, y, raw.hex(), formatted.decode())
        lengths.add(len(raw))
    check(pos == len(output) and len(seen) == 256 and lengths == set(range(2, 21)), "coverage")
    print(len(pairs), "handles x 2 modes, raw lengths 2..20, all 256 bytes PASS")


if __name__ == "__main__":
    ins = extract()
    for addr in (0x6167d29, 0x6167d36, 0x6167d3a, 0x6167d44, 0x6167d4c, 0x6167d5e,
                 0x6167d62, 0x6167d6c, 0x6167d8d, 0x6167f96, 0x6167fa5, 0x6167fa8,
                 0x6167fb2, 0x6167fbe, 0x616800a, 0x6168018, 0x6168020, 0x61c7e61,
                 0x61c7e6b, 0x61c7ef1, 0x61c7ef9, 0x61c7e8f, 0x61c7e92, 0x61c7ea3,
                 0x61c7ecd, 0x61c7ee5, 0x61c7da4, 0x61c7da7, 0x61c7daa, 0x61c7dae):
        i = ins[addr]
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    for site, target in [(0x6167f96, 0x6167d00), (0x6167fbe, 0x61c7e30),
                         (0x61c7ef9, 0x61c7da0), (0x61c7ea3, 0x61c7da0)]:
        check(ins[site].mnemonic == "call" and ins[site].operands[0].imm == target, "xref")
    compare(ins, digit_table(ins))
    # Corrupt the actual decoded LEA displacement in a private copy (A -> a).
    site = 0x61c7da7
    data = bytearray(ins[site].bytes)
    data[-1] += 0x20
    try:
        digit_table({**ins, site: next(md.disasm(bytes(data), site))})
    except ValueError as error:
        check(str(error) == "wrong digit alphabet", "unexpected rejection")
        print("61c7da7", data.hex(), "rejected:", error)
    else:
        raise ValueError("accepted corrupt LEA")
