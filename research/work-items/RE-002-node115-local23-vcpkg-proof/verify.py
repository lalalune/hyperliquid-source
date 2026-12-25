"""RE-002 #3929. Read only repository inputs from the current directory."""
from hashlib import sha256
import json
from pathlib import Path
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def source(path, *markers):
    data = (Path("src/node115-db/vendor") / path).read_bytes()
    body = data.decode().replace("\r\n", "\n")
    for marker in markers:
        check(marker in body, marker)
    print(path, digest(data))
    return body


v = "vcpkg-0.2.15/"
z = "libz-sys-1.1.33/"
pkg = tomllib.loads(source(v + "Cargo.toml"))["package"]
check((pkg["name"], pkg["version"]) == ("vcpkg", "0.2.15"), "package")
source(v + "src/lib.rs", "pub fn find_package(&mut self, port_name:",
       "for line in &lib.cargo_metadata")
dep = tomllib.loads(source(z + "Cargo.toml"))["build-dependencies"]
check(dep["vcpkg"]["version"] == "0.2.11", "build dependency")
build = source(z + "build.rs", 'let target = env::var("TARGET").unwrap();',
               'if target.contains("windows") && try_vcpkg() {',
               'vcpkg::Config::new()\n        .emit_includes(true)\n        .find_package("zlib")')
check(build.count("try_vcpkg()") == 2, "definition and one call")
source(z + "src/lib.rs", "pub type uInt = c_uint;", "pub fn inflateSetDictionary(",
       "dictionary: *const Bytef,\n        dictLength: uInt,")
source("librocksdb-sys-0.11.0+8.1.1/rocksdb/util/compression.h",
       "const Slice& GetRawDict() const { return slice_; }",
       "if (compression_dict.size()) {", "st = inflateSetDictionary(",
       "static_cast<unsigned int>(compression_dict.size())",
       "LZ4_setStreamDecode(stream, compression_dict.data(),")
print("libz-sys build.rs TARGET=x86_64-unknown-linux-gnu windows guard=false")

node = Path("artifacts/node/115/hl-node")
with node.open("rb") as f:
    h = digest(f.read())
    check(h == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
    print("node115", h)
    f.seek(0)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
    bss = elf.get_section_by_name(".bss")
    check(bss["sh_type"] == "SHT_NOBITS" and bss["sh_addr"] <= 0x65001a0
          and 0x65001e0 <= bss["sh_addr"] + bss["sh_size"], "dictionary storage")


def read(a, end):
    check(base <= a < end <= base + len(code), "text range")
    return code[a-base:end-base]


windows = json.loads(Path("research/byte-windows/dep-native-libraries-01.json").read_bytes())["windows"]
for va, name, size in [(0x6307ce0, "inflateSetDictionary", 258),
                       (0x62ed7f0, "LZ4_setStreamDecode", 45)]:
    row, = [w for w in windows if w["start"] == va and w["target"] == "node115"]
    check(row["end"] == va + size and row["label"].endswith(": " + name), name)
    src = row["source"]
    with Path(src["path"]).open("rb") as f:
        f.seek(src["offset"])
        obj = f.read(size)
    actual = read(va, va + size)
    check(len(obj) == size and digest(obj) == src["body_sha256"]
          and digest(actual) == row["target_body_sha256"], "body hashes")
    diffs = [i for i in range(size) if obj[i] != actual[i]]
    print(name, hex(va), size, "source", digest(obj), "target", digest(actual), "diff", diffs)
    check(not diffs, name)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def verify_block(a, data, expected):
    ins = list(md.disasm(data, a))
    check(sum(i.size for i in ins) == len(data), "decode")
    ops = []
    for i in ins:
        if i.mnemonic == "lea" and "[rip" in i.op_str:
            addr = i.address + i.size + i.operands[1].mem.disp
            ops.append(f"lea {i.op_str.split(',')[0]}, {addr:#x}")
        else:
            ops.append(i.mnemonic + " " + i.op_str)
    check(ops == expected, f"block {a:#x} {ops}")


def block(a, end, ops, corrupt=None):
    data = read(a, end)
    verify_block(a, data, ops)
    print(hex(a), data.hex(), " | ".join(ops))
    if corrupt:
        pos, mask = corrupt
        bad = bytearray(data)
        bad[pos-a] ^= mask
        try:
            verify_block(a, bytes(bad), ops)
        except ValueError:
            print("rejected", hex(pos), f"{data[pos-a]:02x}->{bad[pos-a]:02x}")
        else:
            raise ValueError("mutation accepted")


length = ["mov rdx, qword ptr [rax + 0x38]", "test rdx, rdx"]
pointer = "mov rsi, qword ptr [rax + 0x30]"
static = "lea rax, 0x65001a0"
block(0x5db119b, 0x5db11b4, [static, *length, "je 0x5db11b4", pointer, "call 0x62ed7f0"],
      (0x5db119e, 8))


def setup(stream, slot, error, reverse=False):
    zero = ["mov ecx, 0xe", "xor eax, eax"]
    return [f"lea rdi, [rbp - {stream:#x}]", *(zero[::-1] if reverse else zero),
            "mov esi, 0xfffffff2", "mov r10, rdi", f"mov qword ptr [rbp - {slot:#x}], rdi",
            "lea rdx, 0x433f30", "rep stosq qword ptr [rdi], rax", "mov ecx, 0x70",
            "mov rdi, r10", "call 0x6305810", "test eax, eax", f"jne {error:#x}"]


def dictionary(slot):
    return [pointer, f"mov rdi, qword ptr [rbp - {slot:#x}]", "call 0x6307ce0", "test eax, eax"]


block(0x5db13a4, 0x5db1408, [
    *setup(0xb0, 0x140, 0x5db12c7), static, *length, "je 0x5db1408",
    *dictionary(0x140), "jne 0x5db12c7"], (0x5db13ea, 8))
block(0x616c5fc, 0x616c649, [
    *setup(0xd0, 0x110, 0x616c41f, True), "mov rax, qword ptr [r13 + 8]",
    *length, "jne 0x616c880"], (0x616c644, 1))
block(0x616c880, 0x616c89d, [
    *dictionary(0x110), "je 0x616c649", "jmp 0x616c41f"], (0x616c88c, 1))
block(0x6307d24, 0x6307d26, ["mov ebp, edx"], (0x6307d25, 8))
print("PASS 2 zlib sites, 1 LZ4 cross-check, 5 corruptions rejected")
