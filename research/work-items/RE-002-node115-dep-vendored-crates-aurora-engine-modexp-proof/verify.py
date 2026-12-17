"""Static #115 dispatch and source replay. Run from checkout root."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")

P = Path(__file__).resolve().parent
W = P.parent
A = W / "RE-002-node115-aurora-modexp-link"
LOCK = W / "RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock"
NAME = "aurora-engine-modexp"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MOD = 0x1462150
WRAP = 0x5bed650
VT = 0x64bff60
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == TARGET
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == "EM_X86_64"
print("node115", TARGET, "capstone", cs.__version__, "pyelftools", elftools.__version__)
sec = elf.get_section_by_name
relative = {o: a for o, t, a in struct.iter_unpack("<QQq", sec(".rela.dyn").data()) if t == 8}


def read(section, va, size):
    s = sec(section)
    pos = va - s["sh_addr"]
    assert 0 <= pos <= s["sh_size"] - size
    i = s["sh_offset"] + pos
    return node[i:i+size]


inv = json.loads((W / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
facts = json.loads((W / "RE-002-build-provenance/provenance-115.json").read_bytes())["facts"]
[row] = [r for r in inv["vendored"] if r["directory"] == NAME]
[fact] = [r for r in facts if r["key"] == "crate.z_vendor_dir" and r["value"]["dir"] == NAME]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = ("z_vendor/" + NAME + "/").encode()
ro = sec(".rodata")
offsets = [ro["sh_offset"] + ro.data().index(prefix + f.encode()) for f in row["source_files"]]
assert min(offsets) == int(fact["evidence"]["file_offset"], 16)
assert ro.data().count(prefix) == fact["evidence"]["occurrences"] == len(offsets) == 2
assert b"z_forks/aurora-engine-modexp/" not in node
print("paths", list(zip(row["source_files"], map(hex, offsets))))

eh = sec(".eh_frame")
cfi = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                    elf.get_dwarf_info().structs, for_eh_frame=True)
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): (int(r["end_va"], 16), int(r["fde_va"], 16))
             for r in csv.DictReader(f, delimiter="\t")}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start):
    end, addr = index[start]
    entry = cfi._parse_entry_at(addr - eh["sh_addr"])
    assert (entry["initial_location"], entry["address_range"]) == (start, end-start)
    return read(".text", start, end-start)


def cfg(start, data):
    # Ordinary successors only. Calls fall through, no exception edges.
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    seen, todo = {}, [start]
    while todo:
        pc = todo.pop()
        if pc in seen or pc == start + len(data):
            continue
        i = seen[pc] = ins[pc]
        if i.mnemonic in ("ret", "ud2", "int3"):
            continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
            if i.mnemonic == "jmp":
                continue
        todo.append(pc + i.size)
    return seen


def rip(i):
    m = i.operands[-1].mem
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


report = json.loads((A / "linked-comparison.json").read_bytes())
assert report["target_sha256"] == TARGET and report["lock_sha256"] == sha(LOCK.read_bytes())
linked = (A / "linked-code.bin").read_bytes()
ops = {}
for r in report["records"]:
    if not r["symbol"].startswith("_ZN20aurora_engine_modexp"):
        continue
    va = int(r["id"].split("-")[-1], 16)
    b = body(va)
    assert b == linked[r["offset"]:r["offset"]+r["length"]] and sha(b) == r["sha256"]
    ops[va] = r["symbol"].split("17h")[0]
assert len(ops) == 11
print("prior unmasked Aurora only", len(ops), sum(len(body(x)) for x in ops), "bytes")
calls = [i for i in md.disasm(body(MOD), MOD) if i.mnemonic == "call" and
         i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ops]
assert all(i.address in cfg(MOD, body(MOD)) for i in calls)
assert [i.operands[0].imm for i in calls] == [0x145ee20, 0x145ee20, 0x1460390, 0x145ea50]

assert read(".data.rel.ro", VT, 24) == struct.pack("<QQQ", 0, 0, 1)
assert relative[VT+0x50] == WRAP
assert relative[0x64ec358] == 0x64fe3d8
assert read(".data", relative[0x64ec358], 20) == struct.pack("<QQI", 0, 0, 3)
once = cfg(0x5bee2d3, body(0x5bee2d3))
table = rip(once[0x5bee2fc])
assert once[0x5bee2fc].op_str.startswith("rcx,") and table == 0x64c0088
for k, init in enumerate((0x5bee500, 0x5bee2a0)):
    assert relative[table+24+8*k] == init
    path = cfg(init, body(init))
    assert rip(path[init+25]) == VT and path[init+32].op_str == "qword ptr [rax + 8], rcx"
    print("initializer", hex(init), "vtable", hex(VT), "+0x50 ->", hex(WRAP))


def dispatch(start, data, load, call, reg):
    path = cfg(start, data)
    assert rip(path[load]) == 0x64ec358 and path[load].op_str.startswith(reg + ",")
    branch = path[load+12 if reg == "rbx" else load+13]
    assert branch.mnemonic == "jne"
    slow = branch.operands[0].imm
    assert rip(path[slow]) == 0x64ec358
    assert path[slow+7].mnemonic == "call" and path[slow+7].operands[0].imm == 0x5bee2d3
    assert path[slow+12].mnemonic == "jmp" and path[slow+12].operands[0].imm == branch.address + branch.size
    seq = sorted(pc for pc in path if branch.address < pc < call)
    assert sum(path[pc].size for pc in seq) == call - branch.address - branch.size
    moves = [path[pc].op_str for pc in seq if path[pc].mnemonic == "mov"]
    assert f"rsi, qword ptr [{reg}]" in moves
    assert [m for m in moves if m.startswith("rax,")] == [
        f"rax, qword ptr [{reg} + 8]", "rax, qword ptr [rax + 0x50]"]
    assert path[call].mnemonic == "call" and path[call].op_str == "rax"
    return next(pc for pc in seq if path[pc].op_str.endswith("[rax + 0x50]"))


for name, start, load, call, reg in [
    ("Berlin", 0x5c09890, 0x5c09e05, 0x5c09e3c, "rbx"),
    ("Byzantium", 0x5c0a010, 0x5c0a571, 0x5c0a5a8, "rbx"),
    ("Osaka", 0x5c0b080, 0x5c0b59b, 0x5c0b5d2, "r15"),
]:
    data = bytearray(body(start))
    pc = dispatch(start, data, load, call, reg)
    print(name, hex(start), len(data), "provider", hex(load), "slot", hex(pc), "call", hex(call))
    assert data[pc-start+3] == 0x50
    data[pc-start+3] = 0x58
    try:
        dispatch(start, data, load, call, reg)
    except AssertionError:
        continue
    raise ValueError("adjacent method accepted")
print("rejected 3/3 adjacent-method displacements")


def archive(name, version, file):
    packages = tomllib.loads(LOCK.read_text())["package"]
    [pkg] = [p for p in packages if p["name"] == name and p["version"] == version]
    raw = Path(file).read_bytes()
    assert sha(raw) == pkg["checksum"]
    print(name, version, sha(raw))
    return tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")


with archive("revm-precompile", "36.0.3", "work/revm.crate") as rev:
    source = rev.extractfile("revm-precompile-36.0.3/src/modexp.rs").read()
    assert b'#[cfg(not(feature = "gmp"))]' in source
    assert b"aurora_engine_modexp::modexp(base, exponent, modulus)" in source
    assert b"crypto().modexp(base, exponent, modulus)?" in source


def relocs(obj, section):
    rs = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(rs["sh_link"])
    return [(r["r_offset"], r["r_info_type"], r["r_addend"],
             symbols.get_symbol(r["r_info_sym"]).name) for r in rs.iter_relocations()]


def run(*args):
    return subprocess.check_output(args)


rust = ["rustc", "+1.95.0"]
print(run(*rust, "-V").decode().strip(), run("ar", "--version").splitlines()[0].decode())
with tempfile.TemporaryDirectory(dir="work") as tmp, archive(NAME, "1.2.0", "work/aur.crate") as tar:
    root = Path(tmp)
    tar.extractall(root, filter="data")
    src = root / "aurora-engine-modexp-1.2.0/src"
    lib = root / "libaur.rlib"
    out = root / "adapter.o"
    run(*rust, "--crate-type", "rlib", "--crate-name", "aurora_engine_modexp",
        "--edition", "2021", "--cfg", 'feature="std"', "-O", "-C", "overflow-checks=yes",
        "-C", "codegen-units=16", "-o", lib, src / "lib.rs")
    run(*rust, "--crate-type", "lib", "-O", "--emit=obj", "--extern",
        f"aurora_engine_modexp={lib}", P / "adapter.rs", "-o", out)
    obj = ELFFile(io.BytesIO(out.read_bytes()))
    [(off, kind, add, symbol)] = relocs(obj, ".text.adapter")
    assert (off, kind, add) == (43, 9, -4) and symbol.split("17h")[0] == ops[MOD]
    section = ".text." + symbol
    members = [ELFFile(io.BytesIO(run("ar", "p", lib, m)))
               for m in run("ar", "t", lib).decode().splitlines() if m.endswith(".o")]
    [unit] = [m for m in members if m.get_section_by_name(section)]
    standalone = bytearray(unit.get_section_by_name(section).data())
    fields = relocs(unit, section)
    assert len(standalone) == 374 and len(body(MOD)) == 356
    for (pos, typ, a, sym), call in zip(fields[:4], calls, strict=True):
        dest = call.operands[0].imm
        assert sym.split("17h")[0] == ops[dest]
        assert (pos, typ, a) == (call.address-MOD+1, 4, -4)
        assert standalone[pos:pos+4] == bytes(4)
        struct.pack_into("<i", standalone, pos, dest+a-(MOD+pos))
    first = next(i for i, (x, y) in enumerate(zip(standalone, body(MOD))) if x != y)
    print("standalone", len(standalone), "target", len(body(MOD)), "PLT32 linked 4",
          "first difference", hex(first), "remaining fields", len(fields)-4)
    print("helper edges", *(f"{i.address:#x}->{i.operands[0].imm:#x}" for i in calls))
    assert first == 0x4e and first < fields[4][0]
    assert standalone[76:82] == bytes.fromhex("0f8492000000")
    assert body(MOD)[76:82] == bytes.fromhex("0f8489000000")
    print("je +0x4c destinations standalone +0xe4 target +0xdb")

    [slot] = [o for o, a in relative.items() if a == MOD]
    read(".got", slot, 8)
    built = bytearray(obj.get_section_by_name(".text.adapter").data())
    assert built[off:off+4] == bytes(4)
    struct.pack_into("<i", built, off, slot+add-(WRAP+off))
    actual = body(WRAP)
    assert built == actual
    print("adapter", hex(WRAP), len(actual), "unmasked", sha(actual),
          "GOTPCREL", hex(slot), "RELATIVE", hex(MOD))
    altered = bytearray(actual)
    altered[off] ^= 8
    bad_slot = rip(cfg(WRAP, altered)[WRAP+41])
    assert bad_slot != slot and relative.get(bad_slot) != MOD and altered != built
    print("corrupt call slot", hex(bad_slot), "rejected")
