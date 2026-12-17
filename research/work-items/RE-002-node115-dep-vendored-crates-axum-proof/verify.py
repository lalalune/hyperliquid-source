"""Run from repository root. Pass an archive directory for public-source replay."""
import hashlib
import json
import re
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
here = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
inv = json.loads((here.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((here.parent / "RE-002-build-provenance/provenance-115.json").read_text())
path = Path("artifacts/node/115/hl-node")
assert sha(path.read_bytes()) == inv["target"]["sha256"] == prov["sha256"] == digest
print("RE-002 #115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
stream = path.open("rb")
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64" and elf.elfclass == 64
sections = {}
for name in (".rodata", ".data.rel.ro", ".text", ".eh_frame"):
    sec = elf.get_section_by_name(name)
    sections[name] = sec["sh_addr"], sec.data()


def read(name, va, n):
    base, data = sections[name]
    assert 0 <= va - base <= len(data) - n
    return data[va-base:va-base+n]


rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
       if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
base, ro = sections[".rodata"]
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/axum/"
paths = {base+m.start(): m.group() for m in re.finditer(prefix + rb'[\w/]+\.rs', ro)}
vendor, = [v for v in inv["vendored"] if v["directory"] == "axum"]
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir" and f["value"]["dir"] == "axum"]
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
assert sorted(p[len(prefix):].decode() for p in paths.values()) == vendor["source_files"]
assert fact["evidence"]["occurrences"] == len(paths) == 8
assert int(fact["evidence"]["file_offset"], 16) == min(paths) + prefix.index(b"z_vendor") - base + elf.get_section_by_name(".rodata")["sh_offset"]
locations = {}
for slot, ptr in sorted(rel.items()):
    if ptr in paths:
        length, line, col = struct.unpack("<QII", read(".data.rel.ro", slot+8, 16))
        assert len(paths[ptr]) == length
        locations[slot] = paths[ptr][len(prefix):].decode(), line, col
        print(hex(slot), "->", hex(ptr), *locations[slot])
assert len(locations) == 14

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end, fde in [(0x2b71350, 0x2b716e6, 0x11859a0), (0x1463730, 0x14638fc, 0x103fa84),
                        (0x1463900, 0x1463c86, 0xcab4f0)]:
    delta, size = struct.unpack("<iI", read(".eh_frame", fde+8, 8))
    assert fde+8+delta == start and start+size == end
    body = read(".text", start, size)
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    edges = [i.operands[0].imm for i in ins.values() if i.group(cs.CS_GRP_JUMP)
             and i.operands[0].type == cs.CS_OP_IMM]
    assert all(e in ins for e in edges)
    code.update(ins)
    print("FDE", hex(fde), hex(start), size, sha(body), "direct jumps", len(edges))


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def binding(i, target):
    assert i.mnemonic == "call" and rel.get(rip(i)) == target, "wrong call destination"


for va, target in [(0x2b71439, 0x1463730), (0x2b7145f, 0x1463900)]:
    binding(code[va], target)
    print(hex(va), code[va].bytes.hex(), "RELATIVE", hex(rip(code[va])), "->", hex(target))
bad = bytearray(code[0x2b71439].bytes)
bad[2] += 8
try:
    binding(next(md.disasm(bad, 0x2b71439)), 0x1463730)
except AssertionError as err:
    assert str(err) == "wrong call destination"
    print("rejected redirected Allow call", bad.hex(), "->", hex(rel[0x64dfcc8]))
else:
    raise AssertionError("accepted swapped helper")

for va, line, msg in [(0x2b71679, 167, b"future polled after completion"),
                      (0x146389c, 191, b"invalid `Allow` header"),
                      (0x1463b3b, 211, b"called `Result::unwrap()` on an `Err` value")]:
    loc = rip(code[va])
    assert locations[loc][:2] == ("src/routing/route.rs", line)
    addr = rip(code[va-7 if line == 167 else va-14])
    assert read(".rodata", addr, len(msg)) == msg
    print(hex(va), hex(loc), hex(addr), msg.decode())

# Check the two caller arms, ordered argument flow and callee guards.
for va, expected in {
    0x2b71365: "jne 0x2b713d5", 0x2b71377: "je 0x2b71672",
    0x2b713d3: "jmp 0x2b7142f", 0x2b713db: "call 0x2e494b0",
    0x2b713e3: "je 0x2b71665", 0x2b7142f: "lea rsi, [r14 + 0x120]",
    0x2b71436: "mov rdi, rsp", 0x2b71449: "lea rdi, [rsp + 0xf0]",
    0x2b71451: "call qword ptr [rax + 0x30]", 0x2b71454: "lea rdi, [rsp + 0xf0]",
    0x2b7145c: "mov rsi, rsp", 0x2b71465: "cmp byte ptr [r14 + 0x140], 0",
    0x146374b: "mov qword ptr [rsi], 0", 0x1463757: "test r14, r14",
    0x146375a: "je 0x1463798", 0x146377c: "call 0x14676d0",
    0x1463781: "test al, al", 0x1463783: "je 0x14637a3",
    0x1463837: "call 0x1463d00", 0x1463932: "call 0x14676d0",
    0x1463937: "test al, al", 0x1463939: "je 0x1463948",
    0x1463948: "cmp dword ptr [r14], 1", 0x146394c: "jne 0x146393b",
    0x146394e: "mov rcx, qword ptr [r14 + 0x10]", 0x1463952: "cmp rcx, qword ptr [r14 + 8]",
    0x1463956: "jne 0x146393b", 0x1463958: "test rcx, rcx",
    0x146395b: "je 0x1463a2d", 0x1463beb: "call 0x1463d00",
}.items():
    i = code[va]
    assert i.mnemonic + " " + i.op_str == expected, (hex(va), i.op_str)
    print(hex(va), i.bytes.hex(), expected)

# Recompare the prior caller and derive three displacements from ELF data.
rows = json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_text())["windows"]
row, = [r for r in rows if r["start"] == 0x2b71350]
src = row["source"]
ref = Path(src["path"]).read_bytes()[src["offset"]:][:918]
target = read(".text", row["start"], 918)
assert sha(ref) == src["body_sha256"] and sha(target) == row["target_body_sha256"]
record = json.loads(Path(row["evidence"]).read_text())["records"][130]
assert record["source_body_sha256"] == sha(ref)
placed = bytearray(ref)
print("message occurrences", ro.count(b"future polled after completion"))
mask = set()
for r in record["relocations"]:
    off = r["offset"]
    assert r["width"] == 4 and r["addend"] == -4
    mask.update(range(off, off+4))
    print("field", off, r["kind"], ref[off:off+4].hex(), target[off:off+4].hex())
    if off in (235, 273):
        assert r["kind"] == 9
        dest, = [s for s, a in rel.items() if a == {235: 0x1463730, 273: 0x1463900}[off]]
    elif off == 812:
        assert r["kind"] == 2
        # The message alone is non-unique, so leave offset 805 open.
        dest, = [s for s, loc in locations.items() if loc == ("src/routing/route.rs", 167, 33)]
    else:
        continue
    struct.pack_into("<i", placed, off, dest - (row["start"] + off + 4))
    assert placed[off:off+4] == target[off:off+4]
assert all(a == b or n in mask for n, (a, b) in enumerate(zip(ref, target)))
print("caller raw then three placements / 918", *[sum(a == b for a, b in zip(buf, target))
                                                for buf in (ref, placed)], "field bytes", len(mask))

if len(sys.argv) == 1:
    sys.exit(0)

pins = {
    "0.6.19": "a6a1de45611fdb535bfde7b7de4fd54f4fd2b17b1737c0a59b69bf9b92074b8c",
    "0.6.20": "3b829e4e32b91e643de6eafe82b1d90675f5874230191a4ffbc1b336dec4d6bf",
    "0.8.4": "021e862c184ae977658b36c4500f7feac3221ca5da43e3f25bd04ab6c79a29b5",
}
tokens = {191: 'expect("invalid', 211: 'unwrap()', 34: 'unreachable!', 139: '{',
          382: 'expect("Over', 346: 'expect("no r', 373: 'expect("path', 72: 'merge_for_pa',
          717: 'async {', 167: 'expect("future', 83: '{', 437: 'on(filter, h',
          257: 'all_the_tuples!', 113: '{'}
for version, checksum in pins.items():
    archive = Path(sys.argv[1]) / (version + ".crate")
    assert sha(archive.read_bytes()) == checksum
    print(version, checksum)
    with tarfile.open(archive) as tar:
        root = "axum-" + version + "/"
        sources = {f: tar.extractfile(root+f).read().decode().splitlines()
                   for f in vendor["source_files"]}
    hits = 0
    for file, line, column in locations.values():
        token = tokens[line]
        fragment = sources[file][line-1][column-1:column-1+len(token)]
        hits += fragment == token
        print(line, repr(fragment), fragment == token)
    print("coordinate hits", hits, "/", len(locations))
    assert hits == {"0.6.19": 13, "0.6.20": 14, "0.8.4": 0}[version]
    if version == "0.6.19":
        assert sources["src/handler/mod.rs"][231].startswith("all_the_tuples!")
    if version == "0.6.20":
        helpers = "\n".join(sources["src/routing/route.rs"][185:216]) + "\n"

with tempfile.TemporaryDirectory(dir="work") as tmp:
    d = Path(tmp)
    (d/"helpers.rs").write_text(helpers)
    (d/"probe.rs").write_bytes((here/"probe.rs").read_bytes())
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust+["-V"], text=True).strip())
    subprocess.run(rust+["--edition=2021", "-O", "probe.rs"], cwd=d, check=True)
    result = subprocess.check_output([d/"probe"], text=True).splitlines()
    print("Allow x2 then length x6, absent then present", result)
    assert result == ["-", "GET", "-", "-", "0", "1", "10000", "18446744073709551615"] + ["old"]*8
