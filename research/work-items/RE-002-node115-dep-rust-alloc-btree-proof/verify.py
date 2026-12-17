"""Run from repository root. No target execution."""
import csv
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
items = packet.parent
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
commit = "59807616e1fa2540724bfbac14d7976d7e4a3860"
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = node.read_bytes()
assert sha(raw) == digest
print("RE-002 #3929 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
text = elf.get_section_by_name(".text")
code = text.data()
base = text["sh_addr"]
inv = json.loads((items/"RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((items/"RE-002-build-provenance/provenance-115.json").read_text())
assert inv["target"]["sha256"] == prov["sha256"] == digest
assert all(x["directory"] not in ("alloc", "rust-alloc") for x in inv["forks"]+inv["vendored"])
assert any(f["key"] == "rustc.commit_path" and f["value"] == commit for f in prov["facts"])
stamp = "rustc version " + inv["rustc"]
assert stamp.encode() in elf.get_section_by_name(".comment").data()
assert f"/rustc/{commit}/library/alloc/src/collections/btree/node.rs".encode() in raw
rust = ["rustc", "+1.95.0"]
version = subprocess.check_output(rust+["-vV"], text=True)
assert commit in version and "host: x86_64-unknown-linux-gnu" in version
print(stamp, commit, "vendor/fork counts", len(inv["vendored"]), len(inv["forks"]))
lib = Path(subprocess.check_output(rust+["--print","target-libdir"], text=True).strip())
for suffix, expected in [
    ("rlib","74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368"),
    ("rmeta","3e56a61a1419d3d57258e091e59c71e149def89ae20d17de6c49e33a3b025bb4")]:
    path = lib/("liballoc-6e6df4ffe0af4d15."+suffix)
    assert sha(path.read_bytes()) == expected
    print(path.name, expected)

# Each object edge must name the corresponding emitted section.
roles = {"retain":"6retain17h", "next":"ExtractIfInner", "search":"16binary_search_by",
         "remove":"18remove_kv_tracking", "leaf":"14remove_leaf_kv"}
sections = {}
flags = "-O -C overflow-checks=yes -C save-temps -C codegen-units=16 -C lto=thin --edition 2021 model.rs".split()
print(*rust, *flags)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    shutil.copy(packet/"model.rs", tmp)
    subprocess.run(rust+flags, cwd=tmp, check=True)
    for obj in Path(tmp).glob("model.*model*.rcgu.o"):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if not s.name.startswith(".text."):
                    continue
                for role, token in roles.items():
                    if token not in s.name:
                        continue
                    assert role not in sections
                    rel = e.get_section_by_name(".rela"+s.name)
                    fields = []
                    for r in rel.iter_relocations():
                        sym = e.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                        name = sym.name or e.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                    sections[role] = (s.name[6:], s.data(), fields)
names = {s[0]:k for k,s in sections.items()}
names["memcmp"] = "memcmp"
expected = {"retain":[(255,"next")], "next":[(259,"memcmp"),(359,"search"),(668,"remove")],
            "search":[(i,"memcmp") for i in (68,224,266,365,408)],
            "remove":[(292,"leaf"),(510,"leaf")]}
for role, edges in expected.items():
    name, body, fields = sections[role]
    assert [(i,k,a,names[n]) for i,k,a,n in fields] == [
        (i,9 if n=="memcmp" else 4,-4,n) for i,n in edges]
    print(role, len(body), sha(body), name[-55:], edges)

rela = elf.get_section_by_name(".rela.dyn")
dyn = elf.get_section(rela["sh_link"])
slot, = [r["r_offset"] for r in rela.iter_relocations()
         if r["r_info_type"] == 6 and dyn.get_symbol(r["r_info_sym"]).name == "memcmp"]
print("memcmp GLOB_DAT", hex(slot))
dw = elf.get_dwarf_info()
eh = dw.eh_frame_sec
cf = CallFrameInfo(eh.stream, eh.size, eh.address, dw.structs, for_eh_frame=True)
with open("work/index/node-115-fde.tsv") as f:
    rows = {int(r["start_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def decode(va, size):
    off = int(rows[va]["fde_va"],16)
    entry = cf._parse_entry_at(off-eh.address)
    assert isinstance(entry,FDE) and entry["initial_location"] == va and entry["address_range"] == size
    assert base <= va < va+size <= base+len(code)
    actual = code[va-base:va-base+size]
    ins = list(md.disasm(actual, va))
    assert sum(x.size for x in ins) == size
    starts = {x.address for x in ins}
    for x in ins:
        if x.group(cs.CS_GRP_JUMP):
            assert x.operands[0].type == cs.CS_OP_IMM and x.operands[0].imm in starts
    return actual, ins, off

wave = json.loads((items/"RE-002-node115-rust-vendor-wave7-census/census.json").read_text())
prior = {r["start"]:r for r in wave["records"]}
# Fixed address hypotheses from static xrefs. Both high copies share the same callees.
clusters = [
    (0x2317070,0x24516c0,0x24c6070,0x1d5e9a0,0x1d4c840),
    (0x5428d10,0x51eacf0,0x57f7ec0,0x4d30700,0x4d174b0),
    (0x5428e40,0x51ea850,0x57f7ec0,0x4d30700,0x4d174b0)]
def require_match(placed, actual):
    if placed != actual:
        raise ValueError("linked body mismatch")


seen = set()
candidates = bytearray()
for row in clusters:
    addr = dict(zip(roles,row), memcmp=slot)
    for role in expected:
        va = addr[role]
        if va in seen:
            continue
        seen.add(va)
        _, body, fields = sections[role]
        placed = bytearray(body)
        for i,k,a,n in fields:
            assert body[i:i+4] == bytes(4)
            struct.pack_into("<i",placed,i,addr[names[n]]+a-(va+i))
        actual, ins, fde = decode(va,len(body))
        calls = [x for x in ins if x.group(cs.CS_GRP_CALL)]
        assert len(calls) == len(fields)
        for x,(i,k,a,n) in zip(calls, fields):
            assert x.address+x.size == va+i+4
            op = x.operands[0]
            if k == 9:
                assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                dest = x.address+x.size+op.mem.disp
            else:
                assert op.type == cs.CS_OP_IMM
                dest = op.imm
            assert dest == addr[names[n]]
        require_match(placed, actual)
        if role == "retain":
            assert prior[va]["source_body_sha256"] == sha(body)
            assert prior[va]["target_body_sha256"] == sha(actual)
        if role == "next":
            candidates.extend(body)
            assert len(body) == 756 and actual[249:254] == bytes.fromhex("ba14000000")
            # Exercise the same comparison on two independently damaged target copies.
            for pos in (250, 359):
                bad = bytearray(actual)
                bad[pos] ^= 1
                try:
                    require_match(placed, bad)
                except ValueError:
                    print("rejected", hex(va+pos), actual[pos], "->", bad[pos])
                else:
                    raise AssertionError("accepted corrupted target")
        diffs = [i for i,(x,y) in enumerate(zip(body,actual)) if x!=y]
        print(role,hex(va),"fde",hex(fde),"ins",len(ins),"diff",diffs,"linked",sha(actual))
    print("leaf extent mismatch",hex(row[-1]),len(sections["leaf"][1]),"vs",len(decode(row[-1],624)[0]))

assert len(candidates)==2268
if sys.argv[1:] == ["--save"]:
    (packet/"next.bin").write_bytes(candidates)
else:
    assert not sys.argv[1:] and candidates == (packet/"next.bin").read_bytes()
print("PASS 3 x 756 next, source offsets 0 756 1512")
