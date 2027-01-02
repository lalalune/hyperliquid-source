"""Static #115 cache-path checks and independent Rust tests. Run from repo root."""
import csv
import hashlib
import io
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = Path("src/node115-fee-rate-map-codec")
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x49e228


def require(condition, label):
    if not condition:
        raise ValueError(label)


def dispatch(data, insns):
    if len(data) < 256 * 4:
        raise ValueError("dispatch table truncated: %d bytes" % len(data))
    # Includes the fresh sentinel's unused slot for a negative distinction.
    groups = {
        0x17c4768: [0, 0xe0, 0xc0, 0xc2, 0xc3, *range(0xca, 0xd4)],
        0x17c47cb: [0x80], 0x17c4847: [0x90], 0x17c4964: [0xa0],
        0x17c4958: [0xc1], 0x17c499b: [0xc4], 0x17c48cb: [0xc5],
        0x17c48a8: [0xc6], 0x17c4783: [0xc7, 0xc8, 0xc9, *range(0xd4, 0xd9)],
        0x17c4a5e: [0xd9], 0x17c4a27: [0xda], 0x17c4a79: [0xdb],
        0x17c49fa: [0xdc], 0x17c4970: [0xdd], 0x17c48fc: [0xde],
        0x17c492d: [0xdf], 0x17c54c4: [1],
    }
    for dest, categories in groups.items():
        for category in categories:
            actual = TABLE + struct.unpack_from("<i", data, category * 4)[0]
            require(actual == dest and actual in insns,
                    f"category {category:02x} -> {actual:x}, expected {dest:x}")
    return groups


def inspect_target(stream):
    require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "target")
    print("RE-005 #115", DIGEST, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(stream)

    def read(va, size):
        stream.seek(next(elf.address_offsets(va, size)))
        return stream.read(size)

    eh = elf.get_section_by_name(".eh_frame")
    cfi = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                        elf.get_dwarf_info().structs, for_eh_frame=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    for fde, start, size, digest in [
        (0xd54574, 0x27667a0, 96, "2510659275ac92401629df6e083f5c27d84f049037075f5badc2b92b7951c8da"),
        (0x1085340, 0x17c4630, 3806, "7b5cc7601bf9b262966df3e06f4a128547975ffb08df9fd7d582c52425b126a7"),
    ]:
        record = cfi._parse_entry_at(fde - eh["sh_addr"])
        require((record["initial_location"], record["address_range"]) == (start, size), "FDE")
        body = read(start, size)
        require(hashlib.sha256(body).hexdigest() == digest, "body")
        decoded = {i.address: i for i in md.disasm(body, start)}
        require(sum(i.size for i in decoded.values()) == size, "partial disassembly")
        for i in decoded.values():
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                require(i.operands[0].imm in decoded, f"branch {i.address:x}")
        print(f"FDE {fde:x} [{start:x},{start+size:x}) {len(decoded)} instructions {digest}")
        code.update(decoded)

    def rip(addr):
        i = code[addr]
        return addr + i.size + i.disp

    require(read(rip(0x27667a8), 15) == b"FeeRateMapSerde", "name")
    require(code[0x27667b4].operands[1].imm == 15, "length")
    for addr, kind, dest in [(0x27667b9, "call", 0x17c4630),
                             (0x17c4644, "jne", 0x17c4663),
                             (0x17c4671, "jne", 0x17c4754)]:
        require(code[addr].mnemonic == kind and code[addr].operands[0].imm == dest, "xref")
    require(rip(0x17c4757) == TABLE, "table base")
    for lo, hi in [(0x27667a8, 0x27667be), (0x17c4640, 0x17c4646),
                   (0x17c4663, 0x17c4695), (0x17c4719, 0x17c4726),
                   (0x17c4754, 0x17c477e), (0x17c4847, 0x17c4874),
                   (0x17c4964, 0x17c4970)]:
        for addr, i in code.items():
            if lo <= addr < hi:
                print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    data = bytearray(read(TABLE, 225 * 4))
    for dest, cats in dispatch(data, code).items():
        print(" ".join(f"{c:02x}" for c in cats), "->", hex(dest))
    data[4*0x90:4*0x91] = data[4*0x80:4*0x81]
    try:
        dispatch(data, code)
    except ValueError as error:
        require(str(error) == "category 90 -> 17c47cb, expected 17c4847", "wrong rejection")
        print("corrupt table rejected:", error)
    else:
        raise ValueError("accepted redirected fixarray")


def run(*args):
    print("$", *args, flush=True)
    subprocess.run(args, check=True, stderr=subprocess.STDOUT)


if __name__ == "__main__":
    with TARGET.open("rb") as stream:
        inspect_target(stream)
    inputs = []
    for name in ("manual", "scalar"):
        path = PACKET.parent / "RE-005-node115-fee-rate-map-decode" / (name + "-cases.tsv")
        with path.open() as rows:
            inputs.extend(bytes.fromhex(r["input_hex"]) for r in csv.DictReader(rows, delimiter="\t")
                          if r["input_hex"] != "-")
    require(len(inputs) == 983 and len({b[0] for b in inputs}) == 256, "fixture partition")
    print("cached projections", len(inputs), "distinct wire markers 256")
    run("rustc", "+1.95.0", "-Vv")
    for options in ([], ["--release"]):
        run("cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
            "--manifest-path", str(SOURCE / "Cargo.toml"), "--target-dir", "work/p15target", *options)
