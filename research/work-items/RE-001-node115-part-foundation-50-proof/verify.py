"""RE-001 #3906. Static ELF comparison and independent Rust tests only."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parents[3]
os.chdir(root)
crate = Path("src/node115-first-party-byte-census")
binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 #115", digest, "capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def window(elf, addr, size):
    offsets = list(elf.address_offsets(addr, size))
    if not (len(offsets) == 1):
        raise AssertionError()
    elf.stream.seek(offsets[0])
    data = elf.stream.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


def graph(elf, fde, start, end):
    # #115 uses signed PC-relative 32-bit initial_location in these FDEs.
    _, cie, rel, size = struct.unpack("<IIiI", window(elf, fde, 16))
    if not (fde + 4 - cie in (0xca6ed8, 0x103d604)):
        raise AssertionError()
    if not ((fde + 8 + rel, size) == (start, end - start)):
        raise AssertionError()
    data = window(elf, start, size)
    pending = [start]
    seen = {}
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        if not (start <= pc < end):
            raise AssertionError(hex(pc))
        op = next(decoder.disasm(data[pc-start:pc-start+15], pc, 1))
        seen[pc] = op
        if op.group(cs.CS_GRP_JUMP):
            if not (op.operands[0].type == cs.CS_OP_IMM):
                raise AssertionError()
            pending.append(op.operands[0].imm)
        if pc + op.size == end and op.mnemonic == "call":
            print("terminal call", hex(pc), op.op_str)
            continue
        if op.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(pc + op.size)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) ordinary flow instructions={len(seen)}")
    return seen


def show(g, start, end, expected):
    buf = bytearray()
    while start < end:
        ins = g[start]
        print(f"{start:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
        buf.extend(ins.bytes)
        start += ins.size
    if not (start == end and hashlib.sha256(buf).hexdigest() == expected):
        raise AssertionError()
    return bytes(buf)


with binary.open("rb") as stream:
    elf = ELFFile(stream)
    leaf = graph(elf, 0xecfb5c, 0x45514d0, 0x4551523)
    caller = graph(elf, 0x126017c, 0x3d6e9d0, 0x3d6edcd)
    inline = graph(elf, 0xe8cf50, 0x4230410, 0x42306ea)
    for pc, dest in [(0x3d6ec67, 0x3d6ecb0), (0x3d6ecb8, 0x45514d0),
                     (0x3d6eceb, 0x3c6d3d0), (0x3d6ecfa, 0x3c6d260),
                     (0x4230433, 0x42304b8)]:
        op = (caller if pc in caller else inline)[pc]
        if not (op.mnemonic == ("jno" if pc in (0x3d6ec67, 0x4230433) else "call")):
            raise AssertionError()
        if not (op.operands[0].imm == dest):
            raise AssertionError()
        print(hex(pc), op.mnemonic, hex(dest))
    target = show(leaf, 0x45514d0, 0x4551523,
                  "00bc78a91f54a791f2a241c7673c49ffbba6874ef36928bb474faa0f94add03b")
    show(caller, 0x3d6ecb0, 0x3d6ecff,
         "7604c30e6b1b939ba39310e952997fc28f24344ed5c071df357079bff0ec0326")
    show(inline, 0x42304b8, 0x423052f,
         "0717c8e0b106931fba290e4bb61dd0e8668b5bbd59a03a191d19e0125d3e2c81")


def compare(path, name, reference):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
        section = elf.get_section(sym["st_shndx"])
        if not (not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and
                       s["sh_info"] == sym["st_shndx"] for s in elf.iter_sections())):
            raise AssertionError()
        pos = sym["st_value"]
        body = section.data()[pos:pos+sym["st_size"]]
        if body != reference:
            raise ValueError(name + " raw mismatch")
        print(name, len(body), "raw equal, no relocations")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp).resolve()
    rust = ["rustc", "+1.95.0"]
    subprocess.run(rust + ["--version"], check=True)
    flags = rust + ["--edition=2021", "--crate-type=rlib", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--emit=obj,link", "--out-dir", str(out)]
    name = "node115_first_party_byte_census"
    subprocess.run(flags + ["--crate-name", name, crate / "src/lib.rs"], check=True)
    subprocess.run(flags + ["--extern", f"{name}={out}/lib{name}.rlib",
                            crate / "tests/ring_pair.rs"], check=True)
    compare(out / (name + ".o"), "fp_bounded_offset", target)
    compare(out / "ring_pair.o", "row_offset", target)
    corrupt = bytearray(target)
    if not (corrupt[0x25] == 0x72):
        raise AssertionError()
    corrupt[0x25] = 0x76  # jb -> jbe would accept index == len
    try:
        compare(out / "ring_pair.o", "row_offset", corrupt)
    except ValueError as exc:
        if not (str(exc) == "row_offset raw mismatch"):
            raise AssertionError()
        print("rejected corrupt 0x45514f5 jb -> jbe:", exc)
    else:
        raise AssertionError("accepted changed branch")
    subprocess.run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
                    "--manifest-path", crate / "Cargo.toml", "--", "--nocapture"],
                   check=True, env=dict(os.environ, CARGO_BUILD_JOBS="2",
                                        CARGO_TARGET_DIR=str(out), RUST_TEST_THREADS="1"))
