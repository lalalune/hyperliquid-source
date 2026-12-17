"""Offline x86-64 ET_REL replay for node #115. Run from the repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
from subprocess import check_output
import tomllib

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")


def digest(b):
    return sha256(b).hexdigest()


def one(items):
    item, = items
    return item


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(BytesIO(node))
print("node115", digest(node), "capstone", cs.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
version = check_output(rust + ["-Vv"]).decode()
assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
print(version.strip())
lib = Path(check_output(rust + ["--print", "target-libdir"]).decode().strip())
src = lib.parents[1] / "src/rust/library"
lock = tomllib.loads((src / "Cargo.lock").read_text())
dep = one(x for x in lock["package"] if x["name"] == "rustc-demangle")
assert dep["version"] == "0.1.27"
assert dep["checksum"] == "b50b8869d9fc858ce7266cce0194bd74df58b9d0e3f6df3a9fc8eb470d95c09d"
spec = tomllib.loads((src / "std/Cargo.toml").read_text())["dependencies"][dep["name"]]
assert spec == {"version": dep["version"], "features": ["rustc-dep-of-std"]}
print(dep["name"], spec, dep["checksum"])
archive = lib / "librustc_demangle-146c3f1190dee2e2.rlib"
assert digest(archive.read_bytes()) == "d96214d62f9559cec453b06890c308a5780a89c1e7549d38d9ee72e5baba385a"
member = one(x for x in check_output(["ar", "t", archive]).decode().splitlines() if x.endswith(".o"))
raw = check_output(["ar", "p", archive, member])
assert digest(raw) == "27060a06164f3be5b0a61e3b14e7f26e4313c06ca58ea126037f86c8ca145d37"
print(member, digest(raw))
obj = ELFFile(BytesIO(raw))
sections = list(obj.iter_sections())
symtab = obj.get_section_by_name(".symtab")
body = one(s for s in sections if s.name.startswith(".text.") and "SplitInternalcE4next" in s.name)
print(body.name)


def read(name, va, size):
    s = elf.get_section_by_name(name)
    offset = va - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    start = s["sh_offset"] + offset
    return node[start:start + size]


# The common CIE specifies DW_EH_PE_pcrel | DW_EH_PE_sdata4.
cie = 0xca6ed8
assert read(".eh_frame", cie, 17).hex() == "1400000000000000017a5200017810011b"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def function(fde, va, size):
    length, back, disp, extent = unpack_from("<IIiI", read(".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == cie
    assert (fde + 8 + disp, extent) == (va, size)
    code = read(".text", va, size)
    ins = list(md.disasm(code, va))
    assert sum(i.size for i in ins) == size
    print("FDE", hex(fde), hex(va), size, digest(code))
    return code, ins


base = 0x5c4bdab
target, instructions = function(0xfdeb8c, base, 346)
_, caller = function(0xfde898, 0x5c48e75, 895)
calls = [i.address for i in caller if i.mnemonic == "call" and i.op_str == hex(base)]
assert calls == [0x5c48fc8, 0x5c4900c, 0x5c49068]
starts = {i.address for i in instructions}
branches = [i for i in instructions if i.group(cs.CS_GRP_JUMP)]
assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts for i in branches)
print("caller edges", *map(hex, calls), "internal jumps", len(branches))
function(0xcc31bc, 0x16817e0, 200)
function(0xcc31d8, 0x16818b0, 215)

rela = list(iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
dyn = elf.get_section_by_name(".dynsym")
got = elf.get_section_by_name(".got")
slots = [(a, info, v) for a, info, v in rela if 0 <= a - got["sh_addr"] < got["sh_size"]]
memchr = one(a for a, info, v in slots if info == 8 and v == 0x16818b0)
fail = one(a for a, info, v in slots if info == 8 and v == 0x16817e0)
bcmp = one(a for a, info, v in slots if info & 0xffffffff == 6 and v == 0
           and dyn.get_symbol(info >> 32).name == "bcmp")

# Determine the paired records before reading any code displacements.
records = [s for s in sections if s.name.startswith(".data.rel.ro.")]
index = one(i for i, s in enumerate(records) if s.name.endswith(".149"))
anchor, pattern = records[index:index + 2]
assert pattern.name.endswith(".152")
data = elf.get_section_by_name(".data.rel.ro")
blob = data.data()
assert blob.count(anchor.data()[8:]) == 1
addr = data["sh_addr"] + blob.index(anchor.data()[8:]) - 8
location = addr + anchor.data_size
print("metadata occurrences", blob.count(anchor.data()[8:]), blob.count(pattern.data()[8:]))
for section, va in [(anchor, addr), (pattern, location)]:
    assert va % section["sh_addralign"] == 0 and section.data_size == 24
    r = one(obj.get_section_by_name(".rela" + section.name).iter_relocations())
    assert (r["r_offset"], r["r_info_type"]) == (0, 1)
    sym = symtab.get_symbol(r["r_info_sym"])
    offset = sym["st_value"] + r["r_addend"]
    n, line, col = unpack_from("<QII", section.data(), 8)
    path = sections[sym["st_shndx"]].data()[offset:offset + n]
    string = one(v for a, info, v in rela if a == va and info == 8)
    assert read(".rodata", string, n) == path
    assert read(".data.rel.ro", va, 24) == section.data()
    print(hex(va), hex(string), path.decode(), line, col)

bindings = [(0x9a, 9, "14memchr_aligned", memchr), (0xde, 9, "bcmp", bcmp),
            (0x146, 2, pattern.name, location), (0x156, 9, "16slice_index_fail", fail)]
linked = bytearray(body.data())
assert len(linked) == len(target)
relocs = obj.get_section_by_name(".rela" + body.name)
for r, (off, kind, suffix, dest) in zip(relocs.iter_relocations(), bindings, strict=True):
    sym = symtab.get_symbol(r["r_info_sym"])
    name = sym.name or sections[sym["st_shndx"]].name
    assert name.endswith(suffix) and sym["st_value"] == 0
    assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4)
    ins = one(i for i in instructions if i.address + i.disp_offset == base + off)
    assert ins.disp_size == 4 and ins.mnemonic == ("lea" if kind == 2 else "call")
    assert any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands)
    pack_into("<i", linked, off, dest + r["r_addend"] - (base + off))
    print(hex(off), name, "->", hex(dest))


def differences(candidate):
    return [i for i, (a, b) in enumerate(zip(candidate, target, strict=True)) if a != b]


partial = linked.copy()
partial[326:330] = body.data()[326:330]
print("object differences", differences(body.data()), "GOT-only differences", differences(partial))
assert differences(partial) == [326, 327, 328]
assert linked == target
print("linked equal", len(linked), "masked 0")
for offset in [0, 326]:
    damaged = linked.copy()
    damaged[offset] ^= 1
    assert differences(damaged) == [offset]
    print("corrupt byte rejected", hex(offset))
