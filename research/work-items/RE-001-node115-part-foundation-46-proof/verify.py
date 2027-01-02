"""From repo root, pass the pinned rustc-hex archive. No target execution."""
import hashlib
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-shortstring-intern")
target = Path("artifacts/node/115/hl-node")
archive = Path(sys.argv[1])
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (hashlib.sha256(target.read_bytes()).hexdigest() == digest):
    raise AssertionError()
if not (hashlib.sha256(archive.read_bytes()).hexdigest() == "3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6"):
    raise AssertionError()
print(packet.name, digest)
print(platform.system(), platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
f = target.open("rb")
elf = ELFFile(f)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    data = f.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


def body(record, start, size):
    # Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    cie_delta, delta, length = struct.unpack("<IiI", read(record+4, 12))
    cie = record+4-cie_delta
    if not (cie in (0xca6ed8, 0x103d604)):
        raise AssertionError()
    if not (read(cie+(16 if cie == 0xca6ed8 else 24), 1) == b"\x1b"):
        raise AssertionError()
    if not (record+8+delta == start and length == size):
        raise AssertionError()
    data = read(start, size)
    print(f"FDE {record:x} [{start:x},{start+size:x})", size, hashlib.sha256(data).hexdigest())
    return data


def decode(data, start):
    ins = {i.address: i for i in md.disasm(data, start)}
    if not (sum(i.size for i in ins.values()) == len(data)):
        raise AssertionError()
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            if not (i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in ins):
                raise AssertionError()
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


parser = body(0xcb1bd0, 0x150d640, 769)
rows = body(0x1051014, 0x155cd10, 439)
iterator = body(0xfdee6c, 0x5c4dab0, 953)
linked = packet.parent / "RE-002-node115-primitive-types-link/linked-code.bin"
if not (iterator == linked.read_bytes()[7267:8220]):
    raise AssertionError()
print("prior linked iterator 953/953 raw")
ins = decode(parser, 0x150d640)
it = decode(iterator, 0x5c4dab0)
row = {i.address: i for i in md.disasm(rows, 0x155cd10)}
slots = {0x64dff40: 0x1546aa0, 0x64e0b88: 0x150d640, 0x64e0b90: 0x5c4dab0}
rela = elf.get_section_by_name(".rela.dyn")
if not ({a: v for a, typ, v in struct.iter_unpack("<QQq", rela.data())
        if a in slots and typ == 8} == slots):
    raise AssertionError()
for i, slot in [(row[0x155cdab], 0x64dff40), (row[0x155cdc2], 0x64e0b88),
                (ins[0x150d7a2], 0x64e0b90), (ins[0x150d801], 0x64e0b90)]:
    if not (i.address+i.size+i.disp == slot):
        raise AssertionError()
    show(i)
    print(f"RELATIVE {slot:x} -> {slots[slot]:x}")
for a in (0x155cdc8, 0x155cdcd):
    show(row[a])


def split_check(code):
    cmp = code[0x150d68c]
    branch = code[0x150d690]
    if cmp.operands[-1].imm & 255 != 191 or (branch.mnemonic, branch.op_str) != ("jle", "0x150d846"):
        raise ValueError("UTF-8 boundary predicate")


split_check(ins)
bad = bytearray(parser)
bad[0x150d691-0x150d640] ^= 1
try:
    split_check(decode(bytes(bad), 0x150d640))
except ValueError as error:
    print("rejected jle->jg:", error)
else:
    raise AssertionError("corruption escaped")
for va in (0x150d667, 0x150d675, 0x150d679, 0x150d68c, 0x150d690, 0x150d6a3,
           0x150d6a6, 0x150d73c, 0x150d74a, 0x150d752, 0x150d7b6, 0x150d7bc,
           0x150d7bf, 0x150d7c1, 0x150d7c6, 0x150d7cb, 0x150d7d5, 0x150d7e0, 0x150d7e3, 0x150d7f1, 0x150d7f5, 0x150d807,
           0x150d80c, 0x150d83c, 0x150d8e7, 0x150d8f1, 0x150d8fb, 0x150d8ff, 0x150d903, 0x150d90d, 0x150d917, 0x150d920, 0x150d929):
    show(ins[va])
for va in (0x5c4dbab, 0x5c4dbdf, 0x5c4dc73, 0x5c4dd31, 0x5c4de10,
           0x5c4de21, 0x5c4de28, 0x5c4de2c):
    show(it[va])
for va, data in [(0x150d73c, b"0x"), (0x150d846, b"invalid Address"),
                 (0x150d85c, b"string too short to be Address"),
                 (0x150d895, b"leading characters of Address string must be '0'")]:
    i = ins[va]
    addr = va+i.size+i.disp
    if not (read(addr, len(data)) == data):
        raise AssertionError()
    print(f"{va:x} -> {addr:x}", data)
f.close()

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["--version"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    d = Path(tmp)
    with tarfile.open(archive) as crate:
        (d/"hex.rs").write_bytes(crate.extractfile("rustc-hex-2.1.0/src/lib.rs").read())
    subprocess.run(rust+["--edition=2018", "--crate-name=rustc_hex", "--crate-type=rlib",
                         "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj,link",
                         "--out-dir", tmp, str(d/"hex.rs")], check=True)
    with (d/"rustc_hex.o").open("rb") as obj:
        sizes = [s["st_size"] for s in ELFFile(obj).get_section_by_name(".symtab").iter_symbols()
                 if "FromHexIter" in s.name and "4next" in s.name and s["st_size"]]
        print("standalone iterator extents", sizes, "target 953")
    subprocess.run(rust+["--edition=2024", "--crate-name=node115_shortstring_intern",
                         "--crate-type=rlib", "--out-dir", tmp, str(src/"lib.rs")], check=True)
    for mutant in (False, True):
        code = (src/"address.rs").read_text()
        if mutant:
            code = code.replace('tail.strip_prefix("0x").unwrap_or(tail)', "tail")
        (d/"address.rs").write_text(code)
        subprocess.run(rust+["--edition=2024", "--crate-name=cid_address",
                             "--extern", f"node115_shortstring_intern={d}/libnode115_shortstring_intern.rlib",
                             "--crate-type=rlib", "--out-dir", tmp, str(d/"address.rs")], check=True)
        subprocess.run(rust+["--edition=2024", str(src/"tests/offline/differential.rs"),
                             "--extern", f"rustc_hex={d}/librustc_hex.rlib",
                             "--extern", f"node115_shortstring_intern={d}/libnode115_shortstring_intern.rlib",
                             "--extern", f"cid_address={d}/libcid_address.rlib", "-L", tmp,
                             "-o", str(d/"compare")], check=True)
        result = subprocess.run([str(d/"compare")], capture_output=True, text=True)
        print("omit inner strip" if mutant else "actual", result.stdout.strip())
        if not (result.returncode == (2 if mutant else 0)):
            raise AssertionError(result.stderr)
