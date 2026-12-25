"""RE-002 #3929. Static Linux x86-64 ioctl attribution, run from repo root."""
import hashlib
import re
import struct
import tomllib
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(condition, label):
    if not condition:
        raise ValueError(label)


db = Path("src/node115-db")
vendor = db / "vendor"
job = vendor / "jobserver-0.1.35"
cc = vendor / "cc-1.13.0"
rocks = vendor / "librocksdb-sys-0.11.0+8.1.1"
checkpoint = db / "rocksdb-checkpoint"


def source(path, *markers):
    raw = path.read_bytes()
    s = raw.decode()
    for marker in markers:
        check(marker in s, str(path) + " missing " + marker)
    print("source", path.relative_to(db), hashlib.sha256(raw).hexdigest())
    return s


patch = tomllib.loads(source(checkpoint / "Cargo.toml"))["patch"]["crates-io"]
lock = tomllib.loads(source(checkpoint / "Cargo.lock"))["package"]
for root, dep in [(rocks, "cc"), (cc, "jobserver"), (job, "libc")]:
    manifest = tomllib.loads(source(root / "Cargo.toml"))
    name = manifest["package"]["name"]
    version = manifest["package"]["version"]
    check(root.name == name + "-" + version and
          patch[name]["path"] == "../vendor/" + root.name, "local patch")
    check(any(p["name"] == name and p["version"] == version and
              dep in p["dependencies"] for p in lock), "lock edge")
    if root == rocks:
        check("parallel" in manifest["build-dependencies"]["cc"]["features"], "cc feature")
    if root == cc:
        check("dep:jobserver" in manifest["features"]["parallel"] and
              manifest["dependencies"]["jobserver"]["optional"], "jobserver feature")

source(cc / "src/lib.rs", '#[cfg(feature = "parallel")]\n        if objs.len() > 1',
       "parallel::run_commands_in_parallel(")
source(cc / "src/parallel/command_runner.rs", "tokens.acquire(&reactor).await?")
source(cc / "src/parallel/job_token.rs", "jobserver::Client::from_env()",
       'split_once("--jobserver-auth=")', "self.jobserver.inner.try_acquire()")
source(job / "src/lib.rs", '["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"]', "self.inner.available()")
source(job / "src/unix.rs", "MaybeUninit::<c_int>::uninit()",
       "libc::ioctl(self.read.as_raw_fd(), libc::FIONREAD, len.as_mut_ptr())")
source(rocks / "build.rs", 'config.compile("librocksdb.a")')
source(rocks / "rocksdb_lib_sources.txt", "env/io_posix.cc")
cpp = source(rocks / "rocksdb/env/io_posix.cc", "max_size < kMaxVarint64Length * 3",
             "fstat(fd, &buf)", "ioctl(fd, FS_IOC_GETVERSION, &version)",
             "EncodeVarint64(rid, buf.st_dev)", "EncodeVarint64(rid, buf.st_ino)",
             "EncodeVarint64(rid, uversion)")
print("checkpoint build edge librocksdb-sys -> cc/parallel -> jobserver 0.1.35")

binary = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(binary).hexdigest()
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest)
elf = ELFFile(BytesIO(binary))
check(elf["e_machine"] == "EM_X86_64" and elf.little_endian, "ABI")
sec = elf.get_section_by_name


def read(va, n):
    off, = elf.address_offsets(va, n)
    return binary[off:off+n]


def relative(site, length):
    return site + length + struct.unpack("<i", read(site + length - 4, 4))[0]


# Resolve both forms of imported calls, including the PLT's indirect jump.
rel = {}
imports = {}
for section in (".rela.dyn", ".rela.plt"):
    for slot, info, addend in struct.iter_unpack("<QQq", sec(section).data()):
        if info == 8:
            rel[slot] = addend
        elif info & 0xffffffff in (6, 7):
            name = sec(".dynsym").get_symbol(info >> 32).name
            if name in ("ioctl", "fstat"):
                imports[slot] = (info & 0xffffffff, name, addend)
check(imports.get(0x64e89d8) == (6, "ioctl", 0), "GLOB_DAT")
check({k for k,v in imports.items() if v[1] == "ioctl"} == {0x64e89d8, 0x64ee218}, "slots")
for stub, slot, name in [(0x63f0b90, 0x64ee218, "ioctl"), (0x63f1580, 0x64ee710, "fstat")]:
    check(read(stub, 2) == b"\xff%" and relative(stub, 6) == slot and
          imports[slot] == (7, name, 0), "JUMP_SLOT")
    print(f"{name} PLT {stub:#x} -> {slot:#x}")

text = sec(".text")
code = text.data()
base = text["sh_addr"]


def sites(pattern, target, size):
    return [base+i for m in re.finditer(pattern, code) if
            (i := m.start()) + size <= len(code) and
            base+i+size+struct.unpack_from("<i", code, i+size-4)[0] == target]


got = sites(b"\xff[\x15\x25]", 0x64e89d8, 6)
plt = sites(b"[\xe8\xe9]", 0x63f0b90, 5)
check(got == [0x2e6b8d1, 0x5c87550, 0x5c876e8, 0x5c98363, 0x5c9838f,
              0x5c98563, 0x5c98596] and plt == [0x60217bb], "ioctl references")
print(f".text GOT 0x64e89d8 sites={len(got)} PLT sites={len(plt)}")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
for fde, start, size in [(0x11b4f50, 0x2e6b8b0, 394), (0xfe1a58, 0x5c87510, 209),
                         (0xfe1a80, 0x5c875f0, 436), (0x13ccda8, 0x5c98260, 1483),
                         (0x100c8b0, 0x6021740, 289), (0x100c8dc, 0x6021870, 12),
                         (0x100c8f0, 0x6021880, 12)]:
    # Selected .eh_frame CIEs use pcrel sdata4.
    delta, length = struct.unpack("<iI", read(fde+8, 8))
    check((fde+8+delta, length) == (start, size), "FDE range")
    raw = read(start, size)
    body = list(md.disasm(raw, start))
    check(sum(i.size for i in body) == size, "decode")
    ins.update((i.address, i) for i in body)
    print(f"fde {fde:#x} {start:#x}+{size} sha256={hashlib.sha256(raw).hexdigest()}")


def request(raw, va):
    mov, = md.disasm(raw, va)
    check(mov.mnemonic == "mov" and mov.bytes[0] == 0xbe, "ESI immediate")
    return mov.operands[1].imm & 0xffffffff


def verify_request(raw, arg, expected):
    req = request(raw, arg)
    check(req == expected and req != 0x541b, "request mismatch")
    return req


for site in got + plt:
    arg = site - (16 if site in plt else 9 if site == got[0] else 10)
    check(ins[site].mnemonic == "call" and arg in ins, "call boundary")
    between = [i for a,i in ins.items() if arg+5 <= a < site]
    check(all(i.mnemonic in ("mov", "xor") and not i.op_str.startswith(("esi,", "rsi,"))
              for i in between), "request survives")
    expected = 0x80087601 if site in plt else 0xc040ff0b if site in got[1:3] else 0x5421
    req = verify_request(bytes(ins[arg].bytes), arg, expected)
    print(f"ioctl {site:#x} esi={req:#x} {read(arg, site+ins[site].size-arg).hex()}")

helper = 0x6021740
check(sites(b"[\xe8\xe9]", helper, 5) == [0x6021877, 0x6021887], "file ID callers")
for header, slot, entry, offset, cls in [
        (0x64d0eb0, 0x64d0ee0, 0x6021870, 0x28, "PosixRandomAccessFile"),
        (0x64d1070, 0x64d1120, 0x6021880, 0x4c, "PosixWritableFile")]:
    name = f"N7rocksdb{len(cls)}{cls}E".encode() + b"\0"
    ptr = rel[rel[header]+8]
    check(read(ptr, len(name)) == name and read(header-8, 8) == bytes(8)
          and rel[slot] == entry, "RTTI")
    check(cls + "::GetUniqueId(" in cpp and
          read(entry+4, 4) == bytes([0x8b, 0x7f, offset, 0xe9]) and
          relative(entry+7, 5) == helper, "fd tail")
    print(f"{cls} name={ptr:#x} slot={slot:#x} entry={entry:#x} fd=+{offset:#x} {read(entry,12).hex()}")

for addr, op in [(0x6021760, "cmp rdx, 0x1d"), (0x6021764, "ja 0x6021790"),
                 (0x6021766, "xor eax, eax"), (0x602179a, "call 0x63f1580"),
                 (0x60217a2, "je 0x6021766"), (0x60217a6, "lea rdx, [rsp + 8]"),
                 (0x60217c3, "je 0x6021766"), (0x60217e6, "shr rax, 7"),
                 (0x6021816, "shr rcx, 7"), (0x602183e, "shr rdx, 7"),
                 (0x6021854, "sub rax, rbx")]:
    i = ins[addr]
    check(i.mnemonic + " " + i.op_str == op, op)
for addr in (0x602179f, 0x60217c0):
    check(read(addr, 3) == bytes.fromhex("83f8ff"), "compare return with -1")
print("file ID guards and calls", read(0x6021790, 0x60217cf-0x6021790).hex())
print("GetUniqueIdFromFile minimum=30 fstat/GETVERSION failure=0 shifts=7,7,7")
bad = bytearray(read(0x60217ab, 5))
bad[1:] = struct.pack("<I", 0x541b)
check(request(bytes(bad), 0x60217ab) == 0x541b, "control decode")
try:
    verify_request(bytes(bad), 0x60217ab, 0x80087601)
except ValueError as error:
    check(str(error) == "request mismatch", "control reason")
    print("control 0x60217ab", bad.hex(), "FIONREAD detected, file-version binding rejected")
else:
    raise ValueError("accepted corrupted ioctl")
