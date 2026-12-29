"""Offline object-only RE-007 #3920 comparison. Run with python3 -I."""
import difflib
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-005-node115-clearinghouse-fold")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x2703230
SIZE = 1969
RUST = ["rustc", "--target", "x86_64-unknown-linux-gnu", "-Copt-level=3"]


def require(ok):
    if not ok:
        raise ValueError("unexpected input or fold result")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest)
    return data


def target():
    with NODE.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA)
        f.seek(0)
        elf = ELFFile(f)
        hdr = elf.get_section_by_name(".eh_frame_hdr")
        f.seek(hdr["sh_offset"])
        require(f.read(4) == bytes.fromhex("011b033b"))
        f.seek(hdr["sh_offset"] + 12 + 27387 * 8)
        pc, ref = struct.unpack("<ii", f.read(8))
        va = hdr["sh_addr"] + ref
        require(pc + hdr["sh_addr"] == START and va == 0x1132e90)
        eh = elf.get_section_by_name(".eh_frame")
        f.seek(eh["sh_offset"] + va - eh["sh_addr"] + 8)
        delta, size = struct.unpack("<iI", f.read(8))
        require(va + 8 + delta == START and size == SIZE)
        section = elf.get_section_by_name(".text")
        f.seek(section["sh_offset"] + START - section["sh_addr"])
        return f.read(size)


def build(tmp, source):
    (tmp / "probe.rs").write_text(source, encoding="utf-8")
    subprocess.run(RUST + [
        "--edition=2021", "--crate-type=lib", "-Coverflow-checks=yes",
        "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
        "--extern", "ev=libev.rlib", "--emit=obj", "--crate-name", "chfold",
        "probe.rs"], cwd=tmp, check=True)
    hits = []
    for obj in tmp.glob("chfold*.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and re.search("^_RINvXs4_NtNt[^_]+_5alloc3vec9into_iter.*8IntoIter.*5Order.*8Iterator4fold", sym.name):
                    section = elf.get_section(sym["st_shndx"])
                    require(sym["st_value"] == 0 and section.data_size == sym["st_size"])
                    hits.append(section.data())
    body, = hits
    return body


def decode(data, base):
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data, base))
    require(sum(i.size for i in ins) == len(data))
    return ins


def matches(a, b, key):
    seq = difflib.SequenceMatcher(None, list(map(key, a)), list(map(key, b)), autojunk=False)
    return sum(m.size for m in seq.get_matching_blocks())


def report(name, data, ref):
    ins = decode(data, 0)
    mn = matches(ref, ins, lambda i: i.mnemonic)
    ops = matches(ref, ins, lambda i: (i.mnemonic, re.sub(r"0x[0-9a-f]{5,}", "X", i.op_str)))
    moves = [hex(i.address) for i in ins if i.mnemonic == "cmovb"]
    print(name, sha(data), len(data), len(ins), mn, ops, "cmovb", moves)
    return ins, (mn, ops, len(moves))


def check_slots(ins, slot):
    tag = next(n for n, i in enumerate(ins) if i.op_str == "eax, 0x1a2" and i.mnemonic == "cmp")
    require(any(i.mnemonic == "lea" and i.op_str == f"rdi, [rsp + {slot:#x}]"
                for i in ins[tag-8:tag]))
    require(ins[tag+2].op_str == f"rax, qword ptr [rsp + {slot+24:#x}]")
    require(any(i.mnemonic == "lea" and i.op_str == f"rsi, [rsp + {slot+8:#x}]"
                for i in ins[tag:]))
    require(sum(i.mnemonic == "cmovb" for i in ins) == 2)


def main():
    print("RE-007 #3920 python3 -I replay.py", SHA)
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    print(version, "capstone", capstone.__version__)
    require(version.startswith("rustc 1.95.0 (59807616e"))
    data = target()
    require(sha(data) == "e8782ae4dee8174537e0b864cf701e1a5676a766fb70ff0ec19b8d595411212d")
    ref = decode(data, START)
    check_slots(ref, 0x210)
    print("FDE 0x1132e90 [0x2703230,0x27039e1)", sha(data), len(data), len(ref))
    print("variant sha256 bytes instructions mnemonic legacy_operands cmovb_offsets")
    old = pinned(OLD / "rebuilt.bin", "1cbd5872cc5934569956db5dc85a9bb398cdef34a7ea8f8da7c9b27b30fd75b9")
    require(report("linked-prior", old, ref)[1] == (302, 85, 1))
    src = pinned(OLD / "src/main.rs", "de8aa5a61d5570c1439f5445faaeb6657d05c24ac01f9b73085c921382ebd617").decode()
    ev = pinned(OLD / "ev/src/lib.rs", "ce79ce47d1e89a4460bc97f591cbc569dbf937e3ca4045bba3efbdeecaf96ac1")
    prefix = src[:src.index("#[global_allocator]")] + src[src.index("use std"):src.index("pub mod qtys")]
    original = src[src.index("pub mod qtys"):src.index("macro_rules!")]
    changed = (HERE / "fold.rs").read_text(encoding="utf-8")
    for cell, borrow in [(False, False), (False, True), (True, False), (True, True)]:
        qty = changed if cell else original
        run = changed if borrow else original
        tail = qty[:qty.index("pub mod clearinghouses")] + run[run.index("pub mod clearinghouses"):]
        tail = tail.replace("&mut qtys::Qty", "&qtys::Qty")
        if not cell:
            tail = tail.replace("&qtys::Qty", "&mut qtys::Qty")
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            (tmp / "ev.rs").write_bytes(ev)
            subprocess.run(RUST + ["--crate-name", "ev", "--crate-type", "rlib",
                                    "-Cembed-bitcode=yes", "ev.rs"], cwd=tmp, check=True)
            body = build(tmp, prefix + tail)
        ins, stats = report(f"cell={cell},borrow={borrow}", body, ref)
        require(stats[2] == 1 + int(cell))
    check_slots(ins, 0x1f8)
    require(stats[0] > 302 and stats[1] > 85 and len(body) != SIZE)
    bad = bytearray(body)
    move = next(i for i in ins if i.mnemonic == "cmovb")
    bad[move.address + move.size - 2] ^= 1
    try:
        check_slots(decode(bad, 0), 0x1f8)
    except ValueError:
        print("first conditional-move corruption rejected")
    else:
        raise ValueError("undetected condition change")
    print("unmatched, raw candidate object disassembly (section offsets)")
    for i in ins:
        print(f"{i.address:04x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


if __name__ == "__main__":
    main()
