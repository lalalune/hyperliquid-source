"""Run from checkout root. Only the independently built probe is executed."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")

HERE = Path(__file__).resolve().parent
BUILD = Path("work/alloy-log-115")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENC = 0x14505e0
CALLER = 0x43144e0
LOG = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-primitives/src/log/mod.rs"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        assert self.elf["e_machine"] == "EM_X86_64"
        self.sections = [s for s in self.elf.iter_sections() if s["sh_flags"] & 2]
        rel = self.elf.get_section_by_name(".rela.dyn")
        self.ptr = {a: z for a, info, z in struct.iter_unpack("<QQq", rel.data()) if info == 8}
        self.data = data

    def read(self, a, n):
        s, = [s for s in self.sections if s["sh_addr"] <= a
              and a + n <= s["sh_addr"] + s["sh_size"]]
        i = a - s["sh_addr"] + s["sh_offset"]
        return self.data[i:i+n]

    def location(self, a):
        n, line, col = struct.unpack("<QII", self.read(a+8, 16))
        return self.read(self.ptr[a], n), line, col


def rip(i):
    m, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM]
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def decode(data, start):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def frame(start, end):
    row = rows[start]
    f = int(row["fde_va"], 16)
    # #115 .eh_frame uses pcrel sdata4 for these records.
    size, back, delta, span = struct.unpack("<IIiI", node.read(f, 16))
    assert size >= 12 and f+4-back == int(row["cie_va"], 16)
    assert (f+8+delta, span) == (start, end-start)
    assert int(row["end_va"], 16) == end and row["section"] == ".text"
    body = node.read(start, span)
    ins = decode(body, start)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print(f"FDE {f:#x} [{start:#x},{end:#x}) {span}B {len(ins)} insns sha256={digest(body)}")
    return ins


def edge(ins, a, op, dest):
    i = ins[a]
    assert i.mnemonic == op and i.operands[0].imm == dest
    print(f"{a:#x} {op} {dest:#x}")


def show(ins, *addresses):
    for a in addresses:
        i = ins[a]
        print(f"{a:#x} {i.mnemonic} {i.op_str}")


def overflow(image, body, start):
    ins = decode(body, start)
    lea, call = ins[start+389], ins[start+396]
    assert (lea.mnemonic, call.mnemonic) == ("lea", "call")
    loc, slot = rip(lea), rip(call)
    path, line, col = image.location(loc)
    assert (line, col) == (195, 13), "wrong encoder location"
    assert path.endswith(b"/src/log/mod.rs")
    return loc, slot, image.ptr[slot]


data = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(data) == SHA
print("RE-002 #3929 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
node = Image(data)
inv = json.loads((HERE.parent/"RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((HERE.parent/"RE-002-build-provenance/provenance-115.json").read_text())
assert inv["target"]["sha256"] == prov["sha256"] == SHA
name = "alloy-primitives"
v, = [r for r in inv["vendored"] if r["directory"] == name]
assert v["source_files"] == ["src/log/mod.rs"] and v["version_in_path"] is None
assert all(r["directory"] != name for r in inv["forks"])
fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir" and r["value"]["dir"] == name]
assert fact["value"]["version_in_path"] is None
assert data.count(b"z_vendor/alloy-primitives/") == fact["evidence"]["occurrences"] == 1
assert data.index(b"z_vendor/alloy-primitives/") == int(fact["evidence"]["file_offset"], 16)
locations = sorted(a for a, p in node.ptr.items() if p == data.index(LOG))
assert locations == [0x63f6038, 0x63f6050, 0x63f6068]
for a, pos in zip(locations, [(195, 13), (205, 13), (206, 9)]):
    assert node.location(a) == (LOG, *pos)
    print(hex(a), hex(node.ptr[a]), LOG.decode(), *pos)

with open("work/index/node-115-fde.tsv") as f:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
enc = frame(ENC, ENC+656)
caller = frame(CALLER, 0x431527a)
panic = frame(0x1681da0, 0x1681db9)
bulk = frame(0x43c6790, 0x43c67fa)
byte = frame(0x43bdc90, 0x43bdcda)
target = node.read(ENC, 656)
assert overflow(node, target, ENC) == (locations[0], 0x64df520, 0x1681da0)
msg = node.read(rip(panic[0x1681da7]), 28)
assert msg == b"attempt to add with overflow"
print("encoder +392/+398 -> 0x63f6038 / 0x64df520 -> 0x1681da0", msg.decode())
show(enc, 0x14505f4, 0x14505fe, 0x145063c, 0x145069d, 0x14506a1)
for reg, slot, dest in [("rbp", 0x38, 0x43c6790), ("r13", 0x48, 0x43bdc90)]:
    vt = rip(caller[0x4314de6])
    assert vt == 0x64851b8 and node.ptr[vt+slot] == dest
    sites = [hex(i.address) for i in enc.values() if i.mnemonic == "call" and i.op_str == reg]
    assert sites
    print(hex(vt), hex(slot), reg, hex(dest), *sites)
assert node.ptr[rip(caller[0x4314ded])] == ENC
show(caller, 0x4314de0, 0x4314de3, 0x4314de6, 0x4314ded, 0x4314df3)
edge(caller, 0x4314dfb, "jne", 0x4314de0)
show(byte, 0x43bdca0, 0x43bdca4, 0x43bdca7)
show(bulk, 0x43c67bc, 0x43c67c2, 0x43c67c5)
rel, = [r for r in node.elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_offset"] == rip(bulk[0x43c67bc])]
assert rel["r_info_type"] == 6
assert node.elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "memcpy"
print("bulk import memcpy")
for a in [0x43c67ec, 0x43bdcca]:
    edge(bulk if a in bulk else byte, a, "call", 0x43bd910)

show(caller, 0x431461b, 0x4314621, 0x4314628, 0x4315215)
path, line, col = node.location(rip(caller[0x4314621]))
assert path.endswith(b"/alloy-rlp/src/encode.rs") and (line, col) == (409, 9)
print("sum", path.decode(), line, col)
for a in [0x43151d2, 0x43151e1, 0x431521a]:
    assert rip(caller[a]) == 0x64df520
for a, loc in zip([0x43151b9, 0x43151c2, 0x43151cb, 0x43151da], [locations[1]]*2 + [locations[2]]*2):
    assert rip(caller[a]) == loc
    print(hex(a), "->", hex(loc))
edge(caller, 0x43151c0, "jmp", 0x43151d2)
edge(caller, 0x43151c9, "jmp", 0x43151e1)
for start, back, err, outer, branches in [
    (0x43148b0, 0x43149a3, 0x43151b9, 0x43151cb, [0x43148f2, 0x431494f, 0x4314968, 0x431498d, 0x4314996]),
    (0x4314c20, 0x4314d01, 0x43151c2, 0x43151da, [0x4314c60, 0x4314cba, 0x4314cc8, 0x4314ceb, 0x4314cf4]),
]:
    loop = [i for a, i in caller.items() if start <= a < back]
    assert loop[-2].mnemonic == "add" and loop[-2].operands[1].imm == 80
    show(caller, *(i.address for i in loop if i.mnemonic in
                   ("mov", "movabs", "cmp", "shl", "cmove", "bsr", "add", "jns")))
    for a, op, dst in zip(branches, ["jb", "jmp", "jb", "jb", "jb"], [err]*3+[outer, 0x4315215]):
        edge(caller, a, op, dst)
    edge(caller, back, "jne", start)

# Bind the comparison mask to actual object relocations, then check their
# destinations independently in both linked images.
def run(*cmd):
    return subprocess.check_output(cmd, text=True)


print(run("rustc", "+1.95.0", "-Vv").strip())
events = run("cargo", "+1.95.0", "build", "--manifest-path", str(HERE/"Cargo.toml"),
             "--target-dir", str(BUILD), "--release", "--offline", "--locked",
             "-j2", "--message-format=json")
artifacts = {e["target"]["name"]: e for e in map(json.loads, events.splitlines())
             if e["reason"] == "compiler-artifact"}
for crate, filename, coordinates in [
    ("alloy_primitives", "src/log/mod.rs", {195: "self.address.length()", 205: "self.address.length()", 206: "payload_length +"}),
    ("alloy_rlp", "src/encode.rs", {377: "h.payload_length +=", 409: "assert_eq!"}),
]:
    source = Path(artifacts[crate]["manifest_path"]).parent / filename
    lines = source.read_text().splitlines()
    print(crate, filename, digest(source.read_bytes()))
    for number, prefix in coordinates.items():
        line = lines[number-1]
        assert line.strip().startswith(prefix)
        print(number, len(line)-len(line.lstrip())+1, prefix)
exe = artifacts["log_probe"]["executable"]
local = Image(Path(exe).read_bytes())
symbol, = [s for s in local.elf.get_section_by_name(".symtab").iter_symbols()
           if "alloy_primitives..log..Log" in s.name and "Encodable$GT$6encode17" in s.name]
assert symbol["st_size"] == 656
a = symbol["st_value"]
rebuilt = local.read(a, 656)
rlib, = [p for p in artifacts["alloy_primitives"]["filenames"] if p.endswith(".rlib")]
obj = []
for member in run("ar", "t", rlib).splitlines():
    if not member.endswith(".o"):
        continue
    elf = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", rlib, member])))
    sec = elf.get_section_by_name(".text." + symbol.name)
    if sec is not None:
        rels = elf.get_section_by_name(".rela" + sec.name)
        obj.append((sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"])
                                 for r in rels.iter_relocations()]))
(raw, fields), = obj
assert fields == [(392, 2, -4), (398, 9, -4)]
mask = {offset+i for offset, _, _ in fields for i in range(4)}
assert len(raw) == len(rebuilt) == len(target)
assert all(raw[i] == rebuilt[i] == target[i] for i in range(656) if i not in mask)
loc, slot, helper = overflow(local, rebuilt, a)
assert local.location(loc)[0].endswith(b"/alloy-primitives-1.4.1/src/log/mod.rs")
assert any(s["st_value"] == helper and "panic_const_add_overflow" in s.name
           for s in local.elf.get_section_by_name(".symtab").iter_symbols())
print(symbol.name, "object", digest(raw), "relocations", fields)
diff = [i for i in range(656) if rebuilt[i] != target[i]]
print("linked raw differences", diff, "unmasked equal", 656-len(mask))
assert set(diff) <= mask

bad = bytearray(target)
struct.pack_into("<i", bad, 392, locations[1] - (ENC+396))
assert bad != target and all(bad[i] == target[i] for i in range(656) if i not in mask)
try:
    overflow(node, bytes(bad), ENC)
except AssertionError as e:
    assert str(e) == "wrong encoder location"
    print("CONTROL masked LEA redirected to 205:13 passes byte mask, rejected:", e)
else:
    raise AssertionError("accepted wrong location")


def header(n):
    return 1 if n < 56 else 1 + (n.bit_length()+7)//8


def length(t, n, first):
    # Ordinary valid Log inputs only. Singleton data below 0x80 is literal.
    address_data = 22 if n == 1 and first < 128 else 21 + n + header(n)
    payload = address_data + 33*t + header(33*t)
    return payload + header(payload)


lines = run(exe).splitlines()
total = 0
cases = {}
for row in lines[:-1]:
    t, n, first, size = map(int, row.split())
    assert size == length(t, n, first)
    cases[t, n, first] = size
    total += size
assert len(cases) == 420 and lines[-1] == f"total {total}"
print("length/encode/model", len(cases), "cases total", total)
for key in [(0, 0, 0), (0, 1, 127), (0, 1, 128), (0, 32, 0), (0, 33, 0),
            (1, 55, 0), (2, 56, 0), (4, 65536, 255)]:
    print(key, cases[key])
print("PASS")
