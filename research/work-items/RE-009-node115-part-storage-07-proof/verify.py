"""Run from checkout root. Only independently built Rust is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
CRATE = Path("src/node115-replica-end-height")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = {
    0x1390d14: (0x595b520, 0x595bc3a),
    0x104aee8: (0x1500e50, 0x150128b),
    0x104e3c0: (0x1536720, 0x1536a01),
    0xcb1a88: (0x150caf0, 0x150cd87),
    0xcc3190: (0x16815e0, 0x16817d7),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def inspect(stream):
    check(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "target digest")
    print("RE-009 #3910 node #115", SHA, "Capstone", cs.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(stream)

    def read(addr, size):
        stream.seek(next(elf.address_offsets(addr, size)))
        result = stream.read(size)
        check(len(result) == size, "short read")
        return result

    rela = {a: dest for a, info, dest in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    eh = elf.get_section_by_name(".eh_frame")
    for record, (lo, hi) in FDE.items():
        check(0 <= record - eh["sh_addr"] < eh["sh_size"] - 16, "FDE section")
        size, back, delta, span = struct.unpack("<IIiI", read(record, 16))
        cie = record + 4 - back
        # Both CIEs specify R = 0x1b (signed PC-relative dword).
        prefix = bytes.fromhex("00000000017a5200017810011b" if cie == 0xca6ed8 else
                               "00000000017a504c5200017810079b11244b051b1b")
        check(size >= 12 and read(cie + 4, len(prefix)) == prefix, "CIE encoding")
        check(record + 8 + delta == lo and lo + span == hi, "FDE range")
        raw = read(lo, span)
        rows = list(md.disasm(raw, lo))
        check(rows[-1].address + rows[-1].size == hi, "decode extent")
        ins.update((i.address, i) for i in rows)
        print(f"FDE {record:x} {lo:x}..{hi:x} {len(rows)} insns sha256={hashlib.sha256(raw).hexdigest()}")

    def witness(pc, mnemonic, dest=None):
        i = ins[pc]
        check(i.mnemonic == mnemonic, hex(pc))
        print(f"{pc:x} {i.bytes.hex()} {mnemonic} {i.op_str}", end="")
        if dest is not None:
            op = i.operands[-1]
            if op.type == cs.CS_OP_MEM:
                check(op.mem.base == cs.x86.X86_REG_RIP, "RIP")
                slot = pc + i.size + op.mem.disp
                actual = slot if mnemonic == "lea" else rela[slot]
                print(f" [{slot:x}] -> {actual:x}", end="")
            else:
                actual = op.imm
            check(actual == dest, "wrong edge")
            if mnemonic.startswith("j"):
                check(dest in ins and pc + i.size in ins, "branch boundary")
        print()
        return i.operands[-1].imm

    for row in [
        (0x595bb9c, "call", 0x1500e50), (0x595bba5, "test", 1),
        (0x595bba7, "jne", 0x595bb70), (0x595bba9, "add"), (0x595bbb3, "cmovae"),
        (0x1500e89, "lea", 0x4659f2), (0x1500e9e, "lea", 0x4659f4),
        (0x1500f1a, "call", 0x1536720), (0x1500f2d, "je", 0x15011f8),
        (0x1536823, "cmp", 0), (0x1536828, "je", 0x15368a7),
        (0x15368b7, "call", 0x16815e0), (0x15368cd, "cmp", 1),
        (0x15368d5, "jne", 0x153694f), (0x153694f, "call", 0x150caf0),
        (0x1500f3f, "mov", 0x479266), (0x1501019, "cmp", 32),
        (0x1501021, "bt"), (0x1501025, "jb", 0x1500f60),
        (0x150102b, "cmp", 128), (0x1501047, "je", 0x1501095),
        (0x150106c, "cmp", 32), (0x1501070, "je", 0x15010ad),
        (0x150109e, "test", 1), (0x15010b6, "shr", 1), (0x15010b9, "test", 1),
        (0x1500f69, "jne", 0x15010e2), (0x1500f73, "jne", 0x1501175),
        (0x150110d, "cmp", 43), (0x150111b, "cmp", 17),
        (0x150111f, "jae", 0x15011a8), (0x150113a, "ja", 0x15011d5),
        (0x15011b5, "mul"), (0x15011bd, "jo", 0x1501212),
        (0x1501217, "cmp", 10), (0x150121a, "adc", 1),
        (0x15011cc, "add"), (0x15011cf, "jae", 0x15011b0),
        (0x15011d1, "mov", 2), (0x15011d5, "mov", 1),
        (0x15011da, "call", 0x14ccb10), (0x150116e, "xor"),
        (0x15011f8, "mov", 1), (0x15011fd, "mov"),
    ]:
        witness(*row)
    check(read(0x4659f2, 4) == b"wc-l", "command literals")
    mask = witness(0x1500f46, "movabs")
    singles = {witness(0x1501053, "cmp"), witness(0x150107c, "cmp")}
    return mask, singles, bytearray(read(0x479266, 256))


def compare(mask, singles, table):
    def separators():
        return (singles | {x for x in range(33) if mask >> x & 1}
                | {x for x in range(128, 256) if table[x] & 1}
                | {0x2000 + x for x in range(256) if table[x] & 2})

    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        deps = out / "release"
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "-j2", "--manifest-path", CRATE / "Cargo.toml", "--target-dir", out], check=True)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", PACKET / "probe.rs",
                        "-L", f"dependency={deps}/deps", "--extern",
                        f"node115_replica_end_height={deps}/libnode115_replica_end_height.rlib",
                        "-o", out / "probe"], check=True)
        values = subprocess.check_output([out / "probe"], text=True).splitlines()
    observed = {int(x, 16) for x in values}
    check(observed == separators(), f"mismatch {observed ^ separators()}")
    print("PASS 1112064 scalar probes, separators", len(values), *values)
    table[0x2f] ^= 2
    check(observed ^ separators() == {0x202f}, "corruption undetected")
    print("PASS corrupted copy 0x479295 xor 02 rejected at U+202F alone")


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as binary:
        inputs = inspect(binary)
    compare(*inputs)
