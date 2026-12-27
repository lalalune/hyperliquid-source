"""Offline RE-002 #3929. Only the licensed macro generator runs natively."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
V = Path("src/node115-l1-block-number-precompile/vendor")
C, T = V / "crunchy-0.2.4", V / "tiny-keccak-2.0.2"
K, F = 0x5cda380, 0x5cdad40
GOT, COPY, TABLE = 0x64ecb70, 0x64df508, 0x94c518
CIE = 0xca6ed8
RUST = ["rustc", "+1.95.0"]
LINUX = ["--target", "x86_64-unknown-linux-gnu"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, label):
    if not condition:
        raise ValueError(label)


def build(directory, limit):
    feature = ["--cfg", f'feature="limit_{limit}"']
    gen = directory / "generate"
    lib = directory / "libcrunchy.rlib"
    obj = directory / "tiny.o"
    env = dict(os.environ, OUT_DIR=str(directory), CRUNCHY_LIB_SUFFIX="/lib.rs",
               TMPDIR=str(directory))

    def run(*args):
        subprocess.run(args, env=env, check=True, stdout=subprocess.DEVNULL)

    run(*RUST, "--edition=2021", *feature, C/"build.rs", "-o", gen)
    run(gen)
    macro = (directory/"lib.rs").read_bytes()
    check(macro.count(b"(@$v:ident, $a:expr, ") == limit+1, "macro arms")
    print("limit", limit, "generated", sha(macro))
    run(*RUST, *LINUX, "--edition=2021", *feature, "--crate-type=rlib",
        "--crate-name=crunchy", C/"src/lib.rs", "-o", lib)
    run(*RUST, *LINUX, "--edition=2018", "--crate-type=lib", "--crate-name=tiny_keccak",
        "--cfg", 'feature="keccak"', "--extern", f"crunchy={lib}", "-O",
        "-C", "overflow-checks=yes", "-A", "dead_code", "--emit=obj",
        T/"src/lib.rs", "-o", obj)
    return ELFFile(io.BytesIO(obj.read_bytes()))


def read(elf, section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    check(0 <= off <= sec["sh_size"]-size, section)
    elf.stream.seek(sec["sh_offset"]+off)
    return elf.stream.read(size)


def dynamic(node):
    symbols = node.get_section_by_name(".dynsym")
    slots = {}
    for addr, info, add in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data()):
        if addr in (GOT, COPY):
            slots[addr] = (info & 0xffffffff, symbols.get_symbol(info >> 32).name, add)
    check(slots == {GOT: (8, "", K), COPY: (6, "memcpy", 0)}, "dynamic bindings")
    print(f"RELATIVE {GOT:#x}->{K:#x} GLOB_DAT {COPY:#x}->memcpy")


def match_frame(raw, record, size):
    check(raw == record and struct.unpack_from("<I", raw, 12)[0] == size, "FDE placement")


def unwind(node, obj, section, pc, dest, size, pad):
    data = obj.get_section_by_name(".eh_frame").data()
    symbols = obj.get_section_by_name(".symtab")
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == section]
    check((rel["r_info_type"], rel["r_addend"]) == (2, 0), "frame PC32")
    off = rel["r_offset"]-8
    length, back = struct.unpack_from("<II", data, off)
    check(back == off+4 and data[:24] == read(node, ".eh_frame", CIE, 24), "CIE")
    record = bytearray(data[off:off+length+4]) + bytes(pad)
    struct.pack_into("<IIi", record, 0, length+pad, dest+4-CIE, pc-(dest+8))
    raw = read(node, ".eh_frame", dest, len(record))
    match_frame(raw, record, size)
    if pc == F:
        bad = bytearray(raw)
        pos = raw.index(bytes.fromhex("8307")) + 1
        bad[pos] ^= 1
        try:
            match_frame(bad, record, size)
        except ValueError as error:
            check(str(error) == "FDE placement", "wrong rejection")
            print(f"xor1 {dest+pos:#x} rejected RBX save offset")
        else:
            raise ValueError("accepted altered frame")
    # Decode the independently built record before placement, with initial PC at off+8.
    frames = CallFrameInfo(io.BytesIO(data), len(data), 0, DWARFStructs(True, 32, 8), True)
    entry, = [e for e in frames.get_entries() if e.offset == off]
    rows = entry.get_decoded().table
    delta = 14 if pc == K else 0x19b
    row = [r for r in rows if r["pc"] <= entry["initial_location"]+delta][-1]
    check((row["cfa"].reg, row["cfa"].offset) == (7, 152 if pc == K else 288), "CFA")
    for n, reg in enumerate([16, 6, 15, 14, 13, 12, 3], 1):
        check((row[reg].type, row[reg].arg) == ("OFFSET", -8*n), "saved register")
    print(f"FDE {dest:#x} pc={pc:#x}+{size} bytes={len(raw)} pad={pad} sha256={sha(raw)}",
          f"at +{delta:#x} CFA=rsp+{row['cfa'].offset} rbx=CFA-56")


def compare(source, target, label):
    diff = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    print(label, len(source), "placed", sha(source), "target", sha(target), "diff", diff)
    check(source == target, label)


def prove(node, obj, expected):
    syms = obj.get_section_by_name(".symtab")
    for pc, name, size, dest, pad in [(K, "7keccakf7keccakf17h", 1410, 0xfe5558, 0),
                                      (F, "8finalize17h", 765, 0xfe55f0, 4)]:
        sym, = [s for s in syms.iter_symbols() if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
        idx = sym["st_shndx"]
        sec = obj.get_section(idx)
        body = bytearray(sec.data())
        check(sym["st_value"] == 0 and len(body) == sym["st_size"] == size, "size")
        rels = list(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
        target = read(node, ".text", pc, size)
        unwind(node, obj, idx, pc, dest, size, pad)
        check(sha(target) == expected[pc], "catalogue")
        if pc == K:
            perm = sym.name
            r, = rels
            table = obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).data()
            check(len(table) == 192, "table extent")
            compare(table, read(node, ".rodata", TABLE, 192), "round table")
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0x473, 2, -4), "PC32")
            struct.pack_into("<i", body, 0x473, TABLE-4-(K+0x473))
            compare(body, target, "keccakf")
        else:
            fields = {}
            for r in rels:
                off = r["r_offset"]
                if 0x13f <= off < 0x1ae:
                    symbol = syms.get_symbol(r["r_info_sym"]).name
                    check((r["r_info_type"], r["r_addend"]) == (9, -4), "GOTPCREL")
                    slot = {"memcpy": COPY, perm: GOT}[symbol]
                    fields[off] = slot
                    struct.pack_into("<i", body, off, slot-4-(F+off))
            check(fields == {0x15a: GOT, 0x192: COPY}, "loop fields")
            compare(body[0x13f:0x1ae], target[0x13f:0x1ae], "finalize loop")


def edge(body, report):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, F)}
    for addr, slot in [(0x5cdae97, GOT), (0x5cdaed0, COPY)]:
        i = ins[addr]
        check(i.address+i.size+i.disp == slot, "RIP slot")
    check(ins[0x5cdaed9].op_str == "rbx", "call register")
    check(ins[0x5cdaeec].operands[0].imm == 0x5cdaea0, "backedge")
    if report:
        for a, i in ins.items():
            if 0x5cdae7f <= a < 0x5cdaeee:
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def main():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        check(sha(stream.read()) == NODE, "node")
        print("node115", NODE)
        stream.seek(0)
        node = ELFFile(stream)
        dynamic(node)
        windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        expected = {w["start"]: w["target_body_sha256"] for w in windows
                    if w["id"] in ("node115-vendor-5cda380", "node115-ovf-vendor-5cdad40")}
        for crate in (C, T):
            checks = json.loads((crate/".cargo-checksum.json").read_bytes())
            for path, digest in checks["files"].items():
                if path.endswith(".rs") or path == "Cargo.toml":
                    check(sha((crate/path).read_bytes()) == digest, "vendor checksum")
            print(crate.name, checks["package"])
        for limit in (128, 64):
            with tempfile.TemporaryDirectory(dir="work") as tmp:
                prove(node, build(Path(tmp).resolve(), limit), expected)
        body = read(node, ".text", F, 765)
        edge(body, True)
        for addr, reason in [(0x5cdae9a, "RIP slot"), (0x5cdaeda, "call register"),
                             (0x5cdaeed, "backedge")]:
            bad = bytearray(body)
            bad[addr-F] ^= 1
            try:
                edge(bad, False)
            except ValueError as error:
                check(str(error) == reason, "wrong rejection")
                print(f"xor1 {addr:#x} rejected {reason}")
            else:
                raise ValueError("control accepted")


if __name__ == "__main__":
    main()
