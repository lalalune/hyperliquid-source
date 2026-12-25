"""Static node #115 version logging check and local parser experiment."""
import re
import struct
import subprocess
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

packet = Path(__file__).parent
vendor = Path("src/node115-db/vendor")
syslib = vendor / "librocksdb-sys-0.11.0+8.1.1"
rocks = syslib / "rocksdb"


def check(ok, label):
    if not ok:
        raise ValueError(label)


def source(path, *parts):
    data = " ".join(path.read_text(encoding="utf8").split())
    for part in parts:
        check(part in data, part)


source(vendor / "nom-7.1.3/Cargo.toml", 'name = "nom" version = "7.1.3"')
source(vendor / "cexpr-0.6.0/Cargo.toml", '[dependencies.nom] version = "7"')
source(vendor / "cexpr-0.6.0/src/literal.rs", 'many1(complete(decimal))')
source(vendor / "bindgen-0.65.1/Cargo.toml", '[dependencies.cexpr] version = "0.6"')
source(syslib / "Cargo.toml", '[build-dependencies.bindgen] version = "0.65"')
source(syslib / "build.rs", 'config.file("build_version.cc")',
       'Ok("x86_64-unknown-linux-gnu") && env::var_os("ROCKSDB_INCLUDE_DIR").is_none()',
       'fs::copy( "bindings-x86_64-unknown-linux-gnu.rs"', '.header(rocksdb_include_dir() + "/rocksdb/c.h")')
header = rocks / "include/rocksdb/version.h"
source(header, "GetRocksVersionAsString(bool with_patch = true)")
source(syslib / "build_version.cc",
       'std::to_string(ROCKSDB_MAJOR) + "." + std::to_string(ROCKSDB_MINOR)',
       'if (with_patch) { return version + "." + std::to_string(ROCKSDB_PATCH)')
source(rocks / "db/db_impl/db_impl.cc",
       'DumpRocksDBBuildVersion(immutable_db_options_.info_log.get()); DumpDBFileSummary(',
       'immutable_db_options_.Dump(immutable_db_options_.info_log.get()); '
       'mutable_db_options_.Dump(immutable_db_options_.info_log.get()); DumpSupportInfo(',
       r'ROCKS_LOG_HEADER(log, "RocksDB version: %s\n", GetRocksVersionAsString().c_str())')
defines = re.findall(r'^#define (ROCKSDB_(?:MAJOR|MINOR|PATCH)) (\d+)$',
                     header.read_text(), re.M)
check([k for k, _ in defines] == ["ROCKSDB_" + s for s in ("MAJOR", "MINOR", "PATCH")], "header")


def probe(out):
    def build(name, path, dependencies=(), features=(), edition="2018"):
        command = ["rustc", "+1.95.0", "--edition", edition, "--cap-lints=allow",
                   "--crate-name", name, "-L", str(out), "--out-dir", str(out)]
        if name != "digits":
            command += ["--crate-type=rlib"]
        for dep in dependencies:
            command += ["--extern", f"{dep}={out}/lib{dep}.rlib"]
        for feature in features:
            command += ["--cfg", f'feature="{feature}"']
        subprocess.run(command + [str(path)], check=True)

    build("memchr", vendor / "memchr-2.8.4/src/lib.rs", (), ("std", "alloc"), "2021")
    build("minimal_lexical", vendor / "minimal-lexical-0.2.1/src/lib.rs", (), ("std",))
    build("nom", vendor / "nom-7.1.3/src/lib.rs", ("memchr", "minimal_lexical"), ("std", "alloc"))
    build("cexpr", vendor / "cexpr-0.6.0/src/lib.rs", ("nom",))
    build("digits", packet / "digits.rs", ("cexpr", "nom"))
    result = subprocess.check_output([str(out / "digits"), *(f"{k}={v}" for k, v in defines)], text=True)
    check(result.splitlines() == [f"{k} {v}" for k, v in defines], "macro probe")
    print("nom streaming=Incomplete complete=consumed cexpr=Int", result.strip().replace("\n", ", "))
    return [ord(line.split()[1]) for line in result.splitlines()]


with TemporaryDirectory(dir="work") as scratch:
    major, minor, patch = probe(Path(scratch))

node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "digest")
print("node115", digest)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    check(elf["e_machine"] == "EM_X86_64" and elf.little_endian, "ELF")
    sections = {}
    for name in (".text", ".rodata", ".plt", ".eh_frame"):
        sec = elf.get_section_by_name(name)
        sections[name] = (sec["sh_addr"], sec.data())
    rel = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(rel["sh_link"])
    jumps = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
             for r in rel.iter_relocations() if r["r_info_type"] == 7}


def read(section, addr, n):
    base, data = sections[section]
    offset = addr - base
    check(0 <= offset <= len(data) - n, section)
    return data[offset:offset+n]


decoder = Cs(CS_ARCH_X86, CS_MODE_64)
# zPLR with indirect pcrel personality, pcrel sdata4 LSDA and FDE.
cie = read(".eh_frame", 0x13d7108, 25)
check(cie[4:19] == bytes.fromhex("00000000017a504c5200017810079b") and
      cie[23:] == bytes.fromhex("1b1b"), "CIE")
ins = {}
for fde, start, size in [(0x13dc068, 0x5d85480, 9314), (0x13dad44, 0x5d66f90, 512),
                         (0x1417f74, 0x620a710, 2220)]:
    length, backlink, delta, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    check(length >= 12 and fde+4-backlink == 0x13d7108 and
          fde+8+delta == start and span == size, "FDE")
    body = read(".text", start, size)
    print(f"fde={fde:x} [{start:x},{start+size:x}) sha256={sha256(body).hexdigest()}")
    for i in decoder.disasm(body, start):
        ins[i.address] = bytes(i.bytes)

for stub, suffix in [(0x63f1000, "12_M_constructEmc"), (0x63f0f40, "9_M_appendEPKcm"),
                     (0x63f0d80, "_ZdlPvm")]:
    raw = read(".plt", stub, 6)
    slot = stub + 6 + struct.unpack("<i", raw[2:])[0]
    prefix = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
    check(raw[:2] == b"\xff\x25" and jumps[slot] == ("" if suffix.startswith("_") else prefix)+suffix, "PLT")
    print(f"plt={stub:x} {raw.hex()} slot={slot:x} {jumps[slot]}")


def prove(code, emit=False):
    def at(addr, expected):
        raw = code[addr]
        check(raw == bytes.fromhex(expected), f"{addr:x}")
        if emit:
            print(f"{addr:x} {raw.hex()}", end=" ")

    def call(addr, target):
        at(addr, "e8" + struct.pack("<i", target-addr-5).hex())
        if emit:
            print(f"-> {target:x}")

    def literal(addr, op, dest, data):
        at(addr, op + struct.pack("<i", dest-addr-7).hex())
        check(read(".rodata", dest, len(data)+1) == data+b"\0", "literal")
        if emit:
            print(f"-> {dest:x} {data!r}")

    at(0x5d8727e, "488bbb60030000")
    call(0x5d87285, 0x5d66f90)
    call(0x5d87297, 0x5e97ac0)
    at(0x5d8729c, "488bb360030000")
    call(0x5d872a6, 0x60a0b60)
    at(0x5d872ab, "488bb360030000")
    call(0x5d872b9, 0x60a1640)
    at(0x5d872be, "4c8ba360030000")
    literal(0x5d872c5, "488d15", 0x9686f0, b"Compression algorithms supported:")
    at(0x5d66f96, "be01000000")
    at(0x5d66fa1, "4989fc")
    at(0x5d66fba, "488d5c2410")
    at(0x5d66fbf, "4889df")
    call(0x5d66fc2, 0x620a710)
    at(0x5d66fc7, "488b4c2410")
    at(0x5d66fcc, "4c89e6")
    at(0x5d66fcf, "31c0")
    literal(0x5d66fd1, "488d15", 0x439304, b"RocksDB version: %s\n")
    at(0x5d66fd8, "bf05000000")
    call(0x5d66fdd, 0x5fceda0)
    at(0x5d66fe2, "488b7c2410")
    at(0x5d66fe7, "488d6c2420")
    at(0x5d66fec, "4839ef")
    at(0x5d66fef, "740e")
    at(0x5d66ff1, "488b442420")
    at(0x5d66ff6, "488d7001")
    call(0x5d66ffa, 0x63f0d80)
    call(0x5d66fff, 0x620b370)
    at(0x620a723, "4889fb")
    at(0x620a72d, "893424")
    at(0x620a730, "be01000000")
    call(0x620a76c, 0x63f1000)
    at(0x620a771, "488b442470")
    at(0x620a77e, "be01000000")
    at(0x620a783, f"c600{minor:02x}")
    call(0x620a78b, 0x63f1000)
    at(0x620a790, "488b442430")
    at(0x620a795, f"c600{major:02x}")
    at(0x620a7ad, "ba01000000")
    literal(0x620a7b2, "488d35", 0x43821e, b".")
    at(0x620a7b9, "4c89f7")
    call(0x620a7bc, 0x63f0f40)
    at(0x620a80f, "488b542478")
    at(0x620a814, "488b742470")
    call(0x620a865, 0x63f0f40)
    at(0x620a8f5, "803c2400")
    at(0x620a8f9, "0f8491010000")
    at(0x620a904, "be01000000")
    call(0x620a918, 0x63f1000)
    at(0x620a91d, "488b442470")
    at(0x620a925, f"c600{patch:02x}")
    call(0x620a974, 0x63f0f40)
    at(0x620a98e, "ba01000000")
    literal(0x620a993, "488d35", 0x43821e, b".")
    call(0x620a99d, 0x63f0f40)
    at(0x620a9a7, "488b542478")
    at(0x620a9b1, "488b742470")
    call(0x620a9fd, 0x63f0f40)
    at(0x620aa28, "48897308")
    at(0x620aab6, "48894b08")
    if emit:
        print("length stores (patch / skip)")


prove(ins, True)
for site, change in [(0x5d66f96, "be00000000"), (0x620a925, "c60032")]:
    try:
        prove({**ins, site: bytes.fromhex(change)})
    except ValueError as error:
        check(str(error) == f"{site:x}", "control reason")
        print(f"rejected {site:x} {ins[site].hex()}->{change}")
    else:
        raise ValueError("control accepted")
