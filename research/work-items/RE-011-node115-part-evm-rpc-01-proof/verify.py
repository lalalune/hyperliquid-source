"""RE-011 #3922. Static target comparison and independent Rust executions only."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

BASE = 0x14500d0
END = 0x1450253
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK = ROOT / "work/part-evm-rpc-01"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

# Offset from encode_inner, ELF relocation type, object symbol fragment, target VA.
REFS = [
    (0x22, 9, "handle_error", 0x64df498),
    (0x34, 9, "_rjem_malloc", 0x64df480),
    (0x53, 9, "5CACHE", 0x64dfa60),
    (0x8a, 4, "encode_ssse3", 0x144ff90),
    (0xa5, 2, "anon.", 0x455d40),
    (0x10e, 2, "anon.", 0x455d40),
    (0x146, 9, "detect_and_initialize", 0x64dfa68),
    (0x152, 2, "anon.", 0x63f6020),
    (0x158, 9, "panic_const_add_overflow", 0x64df520),
    (0x166, 9, "handle_error", 0x64df498),
    (0x177, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x17f, 4, "_Unwind_Resume", 0x63f0a50),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(elf, va, size):
    off, = elf.address_offsets(va, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


def symbol(elf):
    sym, = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s.name.startswith("_ZN9const_hex12encode_inner") and s["st_size"])
    require(sym["st_size"] == END - BASE, "symbol extent")
    return sym


def build():
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "-j2", "--target-dir", WORK, "--manifest-path", HERE / "Cargo.toml"],
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps"), check=True)
    exe = WORK / "release/forward-hex"
    linked = ELFFile(io.BytesIO(exe.read_bytes()))
    sym = symbol(linked)
    name = ".text." + sym.name
    objects = []
    for path in (WORK / "release/deps").glob("*.forward_hex.*rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj.get_section_by_name(name):
            objects.append(obj)
    obj, = objects
    require(symbol(obj)["st_value"] == 0, "object start")
    body = obj.get_section_by_name(name).data()
    lsda = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
    rel = obj.get_section_by_name(".rela" + name)
    syms = obj.get_section(rel["sh_link"])
    rows = [(r["r_offset"], r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name,
             r["r_addend"]) for r in rel.iter_relocations()]
    print(sym.name, "object", body.hex())
    return exe, linked, sym["st_value"], body, lsda, rows


def compare(target, obj, relocs):
    require(len(target) == len(obj) == END - BASE, "extent")
    instructions = list(MD.disasm(target, BASE))
    require(sum(i.size for i in instructions) == len(target), "incomplete decode")
    starts = {i.address for i in instructions}
    fields = {}
    for ins in instructions:
        if ins.group(cs.CS_GRP_JUMP):
            require(ins.operands[0].imm in starts, "branch outside instruction starts")
        if ins.mnemonic == "call" and ins.imm_size == 4:
            fields[ins.address + ins.imm_offset - BASE] = 4
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                 for o in ins.operands):
            require(ins.disp_size == 4, "RIP width")
            fields[ins.address + ins.disp_offset - BASE] = 9 if ins.mnemonic != "lea" else 2
    require(fields == {p: k for p, k, _, _ in REFS}, "operand map")
    mask = set()
    for (p, k, label, dest), (off, kind, name, add) in zip(REFS, relocs, strict=True):
        require((p, k, -4) == (off, kind, add) and label in name, "relocation")
        require(BASE + p + 4 + struct.unpack_from("<i", target, p)[0] == dest, "destination")
        mask.update(range(p, p + 4))
    diffs = [p for p in range(len(obj)) if target[p] != obj[p]]
    require(set(diffs) <= mask, "non-relocation mismatch")
    return instructions, diffs


def check_simd(elf, linked, rebuilt):
    """Challenge the existing helper match from the two actual call targets."""
    size = 319
    old = read(elf, 0x144ff90, size)
    new = read(linked, rebuilt, size)
    mask = set()
    for start, code in [(0x144ff90, old), (rebuilt, new)]:
        refs = {}
        for i in MD.disasm(code, start):
            if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                   for o in i.operands):
                require(i.size - i.disp_offset == 4, "helper displacement")
                off = i.address - start + i.disp_offset
                refs[off] = i.address + i.size + struct.unpack_from("<i", code, off)[0]
                mask.update(range(off, off + 4))
        require(sorted(refs) == [0x15, 0x1d, 0xae, 0x126], "SIMD references")
        for off, dest in refs.items():
            value = bytes([15]) * 16 if off == 0x15 else b"0123456789abcdef"
            require(read(elf if start == 0x144ff90 else linked, dest, 16) == value,
                    "SIMD table")
    require(all(i in mask or old[i] == new[i] for i in range(size)), "helper code")
    print("existing SIMD helper 303/303 outside four verified table references")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "wrong ELF")
    print("RE-011 #3922 node #115", SHA)
    print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    for start, end in [(0x17480e0, 0x174bd5e), (BASE, END), (0x144ff90, 0x14500cf)]:
        require(fdes[start]["end"] == end, "FDE")
        print("FDE", hex(fdes[start]["fde"]), hex(start), hex(end))
    call, = MD.disasm(read(elf, 0x1748797, 5), 0x1748797)
    require(call.mnemonic == "call" and call.operands[0].imm == BASE, "forward xref")
    print(hex(call.address), call.bytes.hex(), call.mnemonic, call.op_str)
    exe, linked, addr, obj, lsda, relocs = build()
    target = read(elf, BASE, END - BASE)
    insns, diffs = compare(target, obj, relocs)
    require(len(lsda) == 24 and read(elf, fdes[BASE]["lsda"], 24) == lsda, "LSDA")
    print("LSDA", lsda.hex())
    dyn = elf.get_section_by_name(".rela.dyn").data()
    ptr = {a: v for a, k, v in struct.iter_unpack("<QQq", dyn) if k == 8}
    for p, kind, label, dest in REFS:
        rebuilt = addr + p + 4 + struct.unpack("<i", read(linked, addr + p, 4))[0]
        print(hex(p), kind, label, hex(dest), hex(ptr[dest]) if kind == 9 else "-")
        if dest == 0x144ff90:
            check_simd(elf, linked, rebuilt)
        if dest == 0x455d40:
            require(read(linked, rebuilt, 16) == read(elf, dest, 16) == b"0123456789abcdef", "hex")
        if dest == 0x63f6020:
            require(read(elf, ptr[dest], 58).endswith(b"const-hex/src/lib.rs"), "location")
            require(read(linked, rebuilt + 16, 8) == read(elf, dest + 16, 8)
                    == struct.pack("<II", 561, 20), "line/column")
    for i in insns:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    print("raw equal", len(obj)-len(diffs), "/", len(obj), "diff offsets", *map(hex, diffs))
    print("12 displacements, 48 bytes excluded, 339/339 unmasked bytes equal")
    for offset, reason in [(0x47, "non-relocation mismatch"), (0x8a, "destination")]:
        corrupt = bytearray(target)
        corrupt[offset] ^= 1
        try:
            compare(bytes(corrupt), obj, relocs)
        except ValueError as error:
            require(str(error) == reason, "unexpected rejection")
            print("rejected", hex(BASE + offset), reason)
        else:
            raise ValueError("accepted mutation")
    rpc = WORK / "rpc"
    subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
                    "--manifest-path", ROOT / "src/evm-rpc/Cargo.toml", "--target-dir", rpc],
                   check=True)
    deps = rpc / "debug/deps"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", HERE / "check.rs",
                    "-L", f"dependency={deps}", "--extern", f"evm_rpc={rpc}/debug/libevm_rpc.rlib",
                    "-o", WORK / "check"], check=True)
    vectors = subprocess.check_output([exe])
    require(vectors.splitlines() == [b"0x" + part.hex().encode() for i in range(257)
                                     for part in (bytes(range(i)), bytes(range(i, 256)))], "vectors")
    print(subprocess.check_output([WORK / "check"], input=vectors, text=False).decode().strip())


if __name__ == "__main__":
    main()
