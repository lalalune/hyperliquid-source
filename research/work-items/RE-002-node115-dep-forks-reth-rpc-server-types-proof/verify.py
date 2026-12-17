"""Static #115 caller and independent ThinLTO Display comparison. Run from repo root."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FMT, CALLER, RPC = 0x5bd84e0, 0x5bdd2f0, 0x5bda990
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
print("RE-002 #3929 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
with node.open("rb") as f:
    elf = ELFFile(f)
    sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"])
                for s in elf.iter_sections() if s.name in
                (".text", ".eh_frame", ".rodata", ".data.rel.ro", ".rela.dyn")}


def read(section, va, size):
    base, off, length = sections[section]
    assert 0 <= va - base <= length - size
    return raw[off + va - base:off + va - base + size]


base, off, size = sections[".rela.dyn"]
rels = {p: a for p, kind, a in struct.iter_unpack("<QQq", raw[off:off+size]) if kind == 8}
name = "reth-rpc-server-types"
inv = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
assert inv["target"]["sha256"] == SHA
assert [x["source_files"] for x in inv["forks"] if x["directory"] == name] == [["src/result.rs"]]
loc = 0x64bee70
path = f"z_forks/{name}/src/result.rs".encode()
assert raw.count(path) == 1 and rels[loc] == 0x43804f
assert read(".rodata", rels[loc], len(path)+1) == path + b"\0"
assert struct.unpack("<QII", read(".data.rel.ro", loc+8, 16)) == (len(path), 143, 18)
assert [x["evidence"] for x in facts if x["key"] == "crate.z_forks_dir" and x["value"] == name] == [
    dict(file_offset=hex(raw.index(path)), occurrences=1, section=".rodata")]
print(path.decode(), "0x43804f <- RELATIVE 0x64bee70 (43,143,18)")

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def frame(fde, start, n):
    # Shared zPLR CIE, R=0x1b (signed PC-relative 4-byte initial location).
    length, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    assert cie == 0x103d604 and length >= 17
    assert read(".eh_frame", cie+8, 17) == bytes.fromhex("017a504c5200017810079b11244b051b1b")
    assert (fde+8+delta, span) == (start, n)
    data = read(".text", start, n)
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == n
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print("FDE", hex(fde), hex(start), hex(start+n), n, "instructions", len(ins))
    return ins


def dest(i):
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


fmt = frame(0x13c8744, FMT, 394)
caller = frame(0x13c8a9c, CALLER, 896)
rpc = frame(0x13c88a4, RPC, 301)
assert dest(rpc[0x5bdaa39]) == loc
assert dest(rpc[0x5bdaa2b]) == 0x9418a3
assert read(".rodata", 0x9418a3, 29) == b"serializing String can't fail"
base, off, size = sections[".text"]
hits = []
pos = raw.find(b"\xe8", off, off+size-4)
while pos >= 0:
    va = base + pos - off
    if va + 5 + struct.unpack_from("<i", raw, pos+1)[0] == RPC:
        hits.append(va)
    pos = raw.find(b"\xe8", pos+1, off+size-4)
assert hits == [0x5bdd40e] and RPC not in rels.values()
assert dest(caller[0x5bdd3c2]) == 0x64ec268 and rels[0x64ec268] == FMT
assert dest(caller[0x5bdd3ac]) == 0x64bef98
assert fmt[0x5bd8507].op_str == "qword ptr [r14 + 0x18]"
assert rels[0x64bef98+24] == 0x5bdbd40
print("E8 -> rpc_err", list(map(hex, hits)), "formatter 0x64ec268 -> 0x5bd84e0 writer +24 -> 0x5bdbd40")


def boundary(data):
    ins = {i.address: i.mnemonic+" "+i.op_str for i in md.disasm(data, CALLER)}
    checks = {
        0x5bdd304: "mov rax, qword ptr [rsi]", 0x5bdd307: "cmp rax, 0x16",
        0x5bdd30b: "je 0x5bdd36c", 0x5bdd3ca: "jne 0x5bdd550",
        0x5bdd3ea: "mov rcx, qword ptr [rsp + 0x40]",
        0x5bdd3ef: "mov r8, qword ptr [rsp + 0x50]",
        0x5bdd3f4: "test rcx, rcx", 0x5bdd3f7: "je 0x5bdd3fe",
        0x5bdd3f9: "mov rcx, qword ptr [rsp + 0x48]",
        0x5bdd3fe: "lea rdx, [rsp + 0x90]", 0x5bdd406: "mov rdi, r14",
        0x5bdd409: "mov esi, 3", 0x5bdd40e: "call 0x5bda990",
        0x5bdd42c: "call qword ptr [rax + 0x20]",
    }
    for addr, expected in checks.items():
        assert ins.get(addr) == expected, hex(addr)


body = read(".text", CALLER, 896)
boundary(body)
for i in caller.values():
    if 0x5bdd36c <= i.address <= 0x5bdd42c or i.address in (0x5bdd304, 0x5bdd307, 0x5bdd30b):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

# (object relocation kind, symbol substring or literal, destination in #115)
bindings = [
    (2, b"execution reverted", 0x941379), (4, "decode", 0x5bd9010),
    (4, "render", 0x5bd9580), (2, b"revert: ", 0x459760),
    (4, "trim", 0x5bd9aa0), (2, "Display", 0x5bdb6b0),
    (2, b"\x02: \xc0\0", 0x430400), (9, "fmt5write", 0x64df6f0),
    *[(9, "release", 0x64df4a0)]*4, (4, "_Unwind_Resume", 0x63f0a50)
]
assert rels[0x64df6f0] == 0x1680500 and rels[0x64df4a0] == 0x635de30


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        args = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes",
                "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
                "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "probe.rs", "-o", "p"]
        (Path(tmp)/"probe.rs").write_bytes((HERE/"probe.rs").read_bytes())
        print(subprocess.check_output(args[:2]+["-V"], text=True).strip(), " ".join(args))
        subprocess.run(args, cwd=tmp, check=True)
        found = []
        for obj in Path(tmp).glob("p.probe*.o"):
            with obj.open("rb") as f:
                e = ELFFile(f)
                for r in e.iter_sections():
                    if not (r.name.startswith(".rela.text.") and "Reverted" in r.name and "3fmt" in r.name):
                        continue
                    section = e.get_section(r["sh_info"])
                    syms = e.get_section(r["sh_link"])
                    assert any(s.name == section.name[6:] and s["st_size"] == 394 and
                               s["st_value"] == 0 for s in syms.iter_symbols())
                    fields = []
                    for rel, (kind, role, target) in zip(r.iter_relocations(), bindings, strict=True):
                        assert rel["r_info_type"] == kind and rel["r_addend"] == -4
                        sym = syms.get_symbol(rel["r_info_sym"])
                        if isinstance(role, bytes):
                            data = e.get_section(sym["st_shndx"]).data()
                            start = sym["st_value"]
                            assert data[start:start+len(role)] == role == read(".rodata", target, len(role))
                        else:
                            assert role in (sym.name or e.get_section(sym["st_shndx"]).name)
                        fields.append((rel["r_offset"], target))
                    found.append((section.data(), fields))
        [result] = found
        return result


source, fields = build()
target = read(".text", FMT, 394)
mask = set()
for (offset, address), (kind, role, _) in zip(fields, bindings, strict=True):
    [ins] = [i for i in fmt.values() if i.address+i.size == FMT+offset+4]
    assert dest(ins) == address
    assert (ins.imm_size if kind == 4 else ins.disp_size) == 4
    mask.update(range(offset, offset+4))
    print(hex(offset), kind, repr(role), hex(address), hex(rels[address]) if kind == 9 else "-")
assert len(mask) == 52 and len(source) == len(target) == 394


def compare(data):
    for i, (a, b) in enumerate(zip(source, data, strict=True)):
        if i not in mask:
            assert a == b, f"body +{i:#x}"
    for pos, expected in fields:
        assert FMT+pos+4+struct.unpack_from("<i", data, pos)[0] == expected, f"binding +{pos:#x}"


compare(target)
print("394 bytes raw unequal", sum(a != b for a, b in zip(source, target)),
      "normalized equal 342/342; 13/13 disp32 destinations checked")
for check, data, index, reason in [
    (boundary, body, 0x5bdd40a-CALLER, "0x5bdd409"),
    (compare, target, 0x20, "body +0x20"),
    (compare, target, 0x47, "binding +0x47"),
]:
    damaged = bytearray(data)
    damaged[index] ^= 1
    try:
        check(damaged)
    except AssertionError as err:
        assert str(err) == reason
        print("rejected bit flip", reason)
    else:
        raise RuntimeError("corruption accepted")
