"""Static node #115 comparison. Run at the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("verification requires assertions")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
stream = target.open("rb")
elf = ELFFile(stream)


def read(section, va, count):
    sec = elf.get_section_by_name(section)
    offset = va - sec["sh_addr"]
    if not (0 <= offset <= sec["sh_size"] - count):
        raise AssertionError()
    stream.seek(sec["sh_offset"] + offset)
    return stream.read(count)


def body(fde, cie, start, end, expected):
    size, back, delta, extent = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    if not (size >= 12 and fde + 4 - back == cie):
        raise AssertionError()
    if not (read(".eh_frame", cie + 4, 4) == bytes(4)):
        raise AssertionError()
    if not (fde + 8 + delta == start and start + extent == end):
        raise AssertionError()
    code = read(".text", start, extent)
    if not (hashlib.sha256(code).hexdigest() == expected):
        raise AssertionError()
    ins = {i.address: i for i in decoder.disasm(code, start)}
    if not (sum(i.size for i in ins.values()) == extent):
        raise AssertionError()
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            if not (i.operands[0].imm in ins):
                raise AssertionError()
    print(f"FDE {fde:#x} CIE {cie:#x} [{start:#x},{end:#x}) {extent} bytes", expected)
    return ins


caller = body(0x108281C, 0x103D604, 0x17985C0, 0x1798AD5,
              "bf8325e0129032482c81212bdfd6da4be4850c5a521a170e5510a10919fccea9")
leaf = body(0xCD0138, 0xCA6ED8, 0x179B360, 0x179B3B5,
            "90c7bd6c996890a0c04b23ee47ff7aa6bdb911997e320fdb6989e741a090abca")
base = 0x1790000


def at(offset):
    return caller[base + offset]


lea = at(0x85FF)
table = lea.address + lea.size + lea.operands[1].mem.disp
if not (table == 0x486238):
    raise AssertionError()


def dispatch(raw):
    destinations = [table + d for d in struct.unpack("<6i", raw)]
    if not (all(x in caller for x in destinations)):
        raise AssertionError()
    if destinations[7 - 5] != base + 0x87CC:
        raise ValueError("length seven routed away from name checks")
    return destinations


raw = read(".rodata", table, 24)
print("table", hex(table), raw.hex(), [hex(x) for x in dispatch(raw)])
try:
    dispatch(raw[:8] + raw[4:8] + raw[12:])
except ValueError as error:
    print("control substituted length-six destination:", error)
else:
    raise AssertionError("corrupt table accepted")

call = at(0x89A6)
if not (call.mnemonic == "call" and call.operands[0].imm == min(leaf)):
    raise AssertionError()
if not (at(0x89AB).op_str == "ax, ax"):
    raise AssertionError()
if not (at(0x89AE).mnemonic == "je" and at(0x89AE).operands[0].imm == base + 0x869D):
    raise AssertionError()
for start, end in [(0x85CE, 0x860F), (0x87CC, 0x8814), (0x896C, 0x89D7),
                   (0x869D, 0x86C0), (0x8A16, 0x8A58), (0xB360, 0xB3B5)]:
    for addr, ins in (leaf if start == 0xB360 else caller).items():
        if start <= addr - base < end:
            print(f"{addr:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())


def immediate(offset, op="cmp"):
    ins = at(offset)
    if not (ins.mnemonic == op and ins.operands[1].type == cs.CS_OP_IMM):
        raise AssertionError()
    return ins.operands[1].imm


def name(*offsets):
    return bytes(immediate(i) for i in (0x85E8, *offsets))


names = [name(0x87D0, 0x8975, 0x897E, 0x8988, 0x8992, 0x8998),
         name(0x87D0, 0x8970, 0x89BF, 0x89C5, 0x89CB, 0x89D1),
         name(0x87D9, 0x87E2, 0x87EC, 0x87F6, 0x8800, 0x880A)]
if not (names == [b":status", b":scheme", b":method"]):
    raise AssertionError()
print("decoded names", names)
valid_tag, bad_value, error_tag, bad_name, name_tag = [
    immediate(off, "mov") for off in (0x89B8, 0x869D, 0x86A1, 0x8A16, 0x8A1A)]
if not (at(0x89B4).op_str == "word ptr [r14], ax"):
    raise AssertionError()
if not (error_tag == name_tag):
    raise AssertionError()

# Generate an independent Rust consumer with constants from the caller.
probe = """
use decimal::{seven_byte_header, SevenByteHeader::*};
fn main() {
    let [status, scheme, method] = NAMES;
    for original in [status, scheme, method] {
        for index in 1..7 {
            for byte in 0..=255 {
                let mut n = original;
                n[index] = byte;
                let result = seven_byte_header(&n, b"200").unwrap();
                let expected = if n == status { Status(200) }
                    else if n == scheme { Scheme }
                    else if n == method { Method }
                    else { UnknownName };
                assert_eq!(result, expected);
                let mut out = [0xa5; 65];
                result.write_fields(&mut out);
                let mut want = [0xa5; 65];
                if n == status { want[0] = 200; want[1] = 0; want[64] = VALID; }
                else if n != scheme && n != method { want[0] = BADNAME; want[64] = ERROR; }
                assert_eq!(out, want);
            }
        }
    }
    for v in 0..1000u16 {
        let mut out = [0xa5; 65];
        seven_byte_header(&status, format!("{v:03}").as_bytes()).unwrap().write_fields(&mut out);
        let mut want = [0xa5; 65];
        if v < 100 { want[0] = BADVALUE; want[64] = ERROR; }
        else { want[..2].copy_from_slice(&v.to_le_bytes()); want[64] = VALID; }
        assert_eq!(out, want);
    }
}
"""
probe = probe.replace("NAMES", str([list(n) for n in names]))
for key, val in zip(["VALID", "BADVALUE", "ERROR", "BADNAME"],
                    [valid_tag, bad_value, error_tag, bad_name]):
    probe = probe.replace(key, str(val))
rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    lib = root / "libdecimal.rlib"
    src = Path("src/node115-three-digit-decimal/lib.rs")
    print("lib.rs sha256", hashlib.sha256(src.read_bytes()).hexdigest())
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=decimal", src, "-o", lib], check=True)
    test = root / "probe.rs"
    test.write_text(probe)
    exe = root / "probe"
    subprocess.run(rust + [test, "--extern", f"decimal={lib}", "-o", exe], check=True)
    subprocess.run([exe], check=True)
print("PASS 4608 name cases, 1000 decimal cases, 65 output bytes per case")

# Keep the independent implementation's negative compiler comparison.
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "decimal.o"
    subprocess.run(rust + ["--crate-type=lib", "--emit=obj", src, "-o", obj], check=True)
    with obj.open("rb") as data:
        [compiled] = [s.data() for s in ELFFile(data).iter_sections()
                      if s.name.startswith(".text.") and "parse_three_digit_ascii" in s.name]
    original = read(".text", min(leaf), 85)
    print("target leaf", original.hex())
    print("rustc leaf", compiled.hex())
    print("raw lengths", len(original), len(compiled), "equal", original == compiled)
