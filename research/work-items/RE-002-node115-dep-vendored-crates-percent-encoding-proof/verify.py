"""Offline static comparison. Run at repository root with Python 3."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import json
import tarfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
pins = [
    "9b2a4787296e9989611394c33f193f676704af1686e70b8f8033ab5ba9a35a94",
    "e3148f5046208a5d56bcfc03053e3ca6334e51da8dfb19b6cdc8b306fae3283e",
    "9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220",
]


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(va, size):
    for base, limit, offset in sections:
        if base <= va and va + size <= limit:
            start = offset + va - base
            return data[start:start + size]
    raise ValueError(hex(va))


def relative(slot):
    kind, value = rela[slot]
    check(kind == 8, "R_X86_64_RELATIVE")
    return value


def rip(ins):
    check(ins.mnemonic in ("lea", "call") and "rip" in ins.op_str, "RIP operand")
    return ins.address + ins.size + ins.disp


def frame(fde, start, size):
    # #115 .eh_frame CIEs use signed 32-bit PC-relative initial locations.
    delta, extent = unpack_from("<iI", read(fde + 8, 8))
    check((fde + 8 + delta, extent) == (start, size), "FDE interval")
    body = read(start, size)
    code = list(md.disasm(body, start))
    check(sum(i.size for i in code) == size, "incomplete decode")
    local = {i.address for i in code}
    edges = 0
    for i in code:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + size:
                check(dest in local, "branch into instruction")
                edges += 1
    print(f"fde={fde:#x} start={start:#x} bytes={size} internal-jumps={edges}",
          sha256(body).hexdigest())
    instructions.update((i.address, i) for i in code)


def trace_call(site, dest):
    i = instructions[site]
    slot = rip(i)
    check(i.mnemonic == "call" and relative(slot) == dest, "caller edge")
    print(f"call {site:#x} via {slot:#x} -> {dest:#x}")


def build(patch, pin, tmp):
    name = f"percent-encoding-2.3.{patch}"
    archive = packet / (name + ".crate")
    check(sha256(archive.read_bytes()).hexdigest() == pin, "archive")
    src = tmp / name
    (src / "src").mkdir(parents=True)
    with tarfile.open(archive) as tf:
        vcs = json.load(tf.extractfile(name + "/.cargo_vcs_info.json"), object_pairs_hook=_strict_object_pairs_262_2234)
        for file in ["lib.rs"] + (["ascii_set.rs"] if patch == 2 else []):
            (src / "src" / file).write_bytes(tf.extractfile(name + "/src/" + file).read())
    print(name, vcs["git"]["sha1"], "lib.rs", sha256((src / "src/lib.rs").read_bytes()).hexdigest())
    obj = tmp / "candidate.o"
    check_output(["rustc", "+1.95.0", "--crate-name", "percent_encoding",
                  "--crate-type", "lib", "--edition", "2018", "-O", "--cap-lints=allow", "-C", "overflow-checks=yes",
                  "--cfg", 'feature="alloc"', "--cfg", 'feature="std"', "--emit=obj",
                  "--remap-path-prefix", f"{src}={path[:-11].decode()}",
                  "-o", str(obj), str(src / "src/lib.rs")])
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        records = []
        sizes = {}
        for s in elf.iter_sections():
            if s.name.startswith(".data.rel.ro.") and s.data_size == 24:
                reloc, = elf.get_section_by_name(".rela" + s.name).iter_relocations()
                sym = elf.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
                check(reloc["r_offset"] == reloc["r_addend"] == 0 and
                      elf.get_section(sym["st_shndx"]).data() == path + b"\0", "object file path")
                records.append(s.data()[8:])
            for key in ("encoding127_", "PercentDecode11decode_utf8"):
                if s.name.startswith(".text.") and key in s.name:
                    sizes[key] = s.data_size
        check(any(s.data_size == 768 and s.data() == table for s in elf.iter_sections()), "table")
        matches = sum(r in locations for r in records)
        print("location matches", matches, "line/col", [unpack_from("<II", r, 8) for r in records],
              "table=768/768", sizes)
        check(len(records) == 4 and len(sizes) == 2, "candidate sections")
        check(sorted(records) == sorted(locations) if patch < 2 else matches == 0, "version test")


data = target.read_bytes()
check(sha256(data).hexdigest() == digest, "node digest")
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [(s["sh_addr"], s["sh_addr"] + s.data_size, s["sh_offset"])
                for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]
    rela = {a: (t, b) for a, t, b in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
instructions = {}
frame(0x103feb4, 0x14663a0, 279)
frame(0x13c6058, 0x5bb6a60, 779)
frame(0x13c60ac, 0x5bb6d70, 227)
frame(0xfe7d04, 0x5d05f20, 677)
frame(0x13d6e6c, 0x5d0bf20, 2115)
trace_call(0x14663c4, 0x5bb6d70)
trace_call(0x5bb6d8f, 0x5bb6a60)
trace_call(0x5d0bfa0, 0x5bb6a60)
slot = rip(instructions[0x5d0bfa0])
saved = rela[slot]
rela[slot] = (8, 0x5bb6d70)
try:
    trace_call(0x5d0bfa0, 0x5bb6a60)
except ValueError as err:
    check(str(err) == "caller edge", "wrong error")
    print("corrupt RELA addend redirected to UTF8 rejected")
else:
    raise ValueError("corrupt edge accepted")
rela[slot] = saved

path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/percent-encoding/src/lib.rs"
locations = []
for site in (0x5bb6d21, 0x5bb6d00, 0x5bb6d12, 0x5d0619b):
    loc = rip(instructions[site])
    record = read(loc + 8, 16)
    length, line, col = unpack_from("<QII", record)
    check(relative(loc) == 0x4416ae and read(relative(loc), length) == path, "location")
    print(f"{site:#x} -> {loc:#x} -> {relative(loc):#x} {line}:{col}")
    locations.append(record)

for site in (0x5d0bf37, 0x5d0bf3c, 0x5d0611c):
    check(instructions[site].operands[0].imm == (0x5d06194 if site == 0x5d0611c else 0x5d0bf98),
          "branch")
for site, i in instructions.items():
    if (0x5d060a0 <= site <= 0x5d060d7 or 0x5d0bf34 <= site <= 0x5d0bf43
            or 0x5d0bf98 <= site <= 0x5d0bfa0 or site in (0x5d05f3d, 0x5d0611c, 0x5d0619b)):
        print(f"{site:x} {i.mnemonic} {i.op_str}")
mask = int.from_bytes(read(rip(instructions[0x5d05f3d]), 16), "little")
table = read(rip(instructions[0x5d060c2]), 768)
encoded = [b for b in range(256) if b >= 128 or mask >> b & 1]
check(encoded == list(range(33)) + [34, 60, 62, 96] + list(range(127, 256)), "ASCII set")
check(table == b"".join(b"%%%02X" % b for b in range(256)), "uppercase table")
print(f"mask={mask:032x} escaped={len(encoded)}/256 table={sha256(table).hexdigest()}")
with TemporaryDirectory(dir="work") as tmp:
    for patch, pin in enumerate(pins):
        build(patch, pin, Path(tmp).resolve())
