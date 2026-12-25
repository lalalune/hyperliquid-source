"""Static #115 GlobalContext caller and FnOnce shim comparison. Run from repo root."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
PAIR = HERE.parent / "RE-001-node115-secp-global-contexts"
ALLOY = HERE.parent / "RE-011-i3922-alloy-recover-signer"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(b):
    return hashlib.sha256(b).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir="work") as out:
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--offline", "--locked",
                        "--release", "-j2", "--manifest-path", PAIR / "Cargo.toml",
                        "--target-dir", out, "-p", "secp256k1@0.30.0"],
                       env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="false"), check=True)
        lib = Path(out) / "release/libsecp256k1.rlib"
        found = []
        for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
            if name.endswith(".o"):
                obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, name])))
                for sym in obj.get_section_by_name(".symtab").iter_symbols():
                    if "GlobalContext" in sym.name and "5deref17" in sym.name and sym["st_size"]:
                        found.append((obj, sym))
        (obj, sym), = found
        return obj, sym


obj, deref = build()


def data(sym):
    i = sym["st_value"]
    return obj.get_section(sym["st_shndx"]).data()[i:i + sym["st_size"]]


def fields(sym):
    sec = obj.get_section(sym["st_shndx"])
    rel = obj.get_section_by_name(".rela" + sec.name)
    table = obj.get_section(rel["sh_link"])
    return [(r["r_offset"] - sym["st_value"], r["r_info_type"], r["r_addend"],
             table.get_symbol(r["r_info_sym"])) for r in rel.iter_relocations()
            if 0 <= r["r_offset"] - sym["st_value"] < sym["st_size"]]


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print("deref", data(deref).hex())
refs = fields(deref)
for off, kind, add, sym in refs:
    name = sym.name.split(".llvm")[0]
    if name.startswith("anon."):
        name = "anon." + name.split(".")[-1]
    print("deref RELA", off, kind, add, name)
once, ctx, addr, slow, table, init, futex, reload, fail, unwrap = [r[3] for r in refs]
assert once.name == slow.name and "4ONCE" in once.name
assert ctx.name == addr.name == reload.name and "7CONTEXT" in ctx.name
assert obj.get_section(ctx["st_shndx"])["sh_type"] == "SHT_NOBITS" and ctx["st_size"] == 8
assert data(once) == struct.pack("<I", 3)
first, second = fields(table)
assert first[:3] == (24, 1, 0) and second[:3] == (32, 1, 0)
shim, closure = first[3], second[3]
assert "vtable.shim" in shim.name and "Once9call_once" in closure.name
edge, = fields(shim)
assert edge[:3] == (12, 4, -4) and edge[3].name == closure.name
print("vtable", data(table).hex(), "R_X86_64_64 +24 shim +32 closure")
print("shim", data(shim).hex(), "PLT32 +12 -4", closure.name.split(".llvm")[0])

raw = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(raw) == SHA
print("node115", SHA)
elf = ELFFile(io.BytesIO(raw))
sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2]


def read(va, size):
    s, = [s for s in sections if 0 <= va - s["sh_addr"] <= s["sh_size"] - size]
    assert s["sh_type"] != "SHT_NOBITS"
    i = va - s["sh_addr"] + s["sh_offset"]
    return raw[i:i+size]


rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
       if r["r_info_type"] == 8}
windows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
fde = {}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, _, _, frame, *_ = row.split()
    fde[int(start, 16)] = int(end, 16), int(frame, 16)


def body(va):
    end, frame = fde[va]
    delta, length = struct.unpack("<iI", read(frame+8, 8))
    assert frame+8+delta == va and va+length == end == windows[va]["end"]
    b = read(va, length)
    assert digest(b) == windows[va]["target_body_sha256"]
    return b


def unique_ref(va):
    slot, = [k for k, v in rel.items() if v == va]
    return slot


peer, = [r for r in json.loads((PAIR/"records.json").read_bytes())["records"] if r["version"] == "0.30.0"]
c, h, g = peer["start"], peer["shim"], peer["context"]
vt = unique_ref(c) - 32
assert vt == peer["vtable"] and rel[vt+24] == h and data(table) == read(vt, 40)
assert digest(body(c)) == peer["target_body_sha256"]
print("closure independent size", closure["st_size"], "target", len(body(c)))
assert len(data(shim)) == len(body(h)) == 18
assert body(h)[:12] == data(shim)[:12] and body(h)[16:] == data(shim)[16:]


def check_edge(code, address, destination):
    assert struct.unpack_from("<i", code, 12)[0] == destination + edge[2] - (address + edge[0])


check_edge(body(h), h, c)
other, = [r for r in json.loads((PAIR/"records.json").read_bytes())["records"] if r["version"] == "0.31.1"]
try:
    check_edge(body(h), h, other["start"])
except AssertionError:
    print("rejected peer closure", hex(other["start"]), "at fixed shim VA")
else:
    raise ValueError("peer accepted")
print("shim", hex(h), "raw", sum(a == b for a,b in zip(body(h), data(shim))), "/18 PLT32 ->", hex(c))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def rip(code, start):
    for ins in md.disasm(code, start):
        for op in ins.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                yield ins.address-start+ins.disp_offset, ins.address+ins.size+ins.disp


assert sum(v == g for _, v in rip(body(c), c)) == 5
bss = elf.get_section_by_name(".bss")
assert 0 <= g-bss["sh_addr"] <= bss["sh_size"]-8


def location(sym):
    (off, kind, add, path), = fields(sym)
    assert (off, kind, add) == (0, 1, 0)
    _, n, line, col = struct.unpack("<QQII", data(sym))
    suffix = b"secp256k1-0.30.0/src/context.rs"
    assert data(path)[:n].endswith(suffix)
    vendor = b"z_vendor/" + suffix
    ro = elf.get_section_by_name(".rodata")
    assert ro.data().count(vendor) == 1
    end = ro["sh_addr"] + ro.data().index(vendor) + len(vendor)
    va, = [a for a,p in rel.items() if end-256 < p < end and
           read(a+8,16) == struct.pack("<QII",end-p,line,col)]
    print("Location", line, col, hex(va), "file", hex(rel[va]))
    return va


base = 0x14353b0
record, = [r for r in json.loads((ALLOY/"records.json").read_bytes())["records"] if r["start"] == base]
target = body(base)
i = record["source_offset"]
source = (ALLOY/"bodies.bin").read_bytes()[i:i+len(target)]
assert digest(source) == record["source_body_sha256"]
diff = [i for i,(x,y) in enumerate(zip(source,target)) if x != y]
assert diff == record["raw_difference_offsets"]
syms = record["symbols"]
assert syms[11] == futex.name and syms[14] == unwrap.name
assert syms[2] == syms[8] and syms[3] == syms[12]
assert "4ONCE" in syms[2] and "7CONTEXT" in syms[3]
assert syms[0] == "rustsecp256k1_v0_10_0_context_no_precomp"
static = unique_ref(0x5c4e440)-0xa8
assert rel[static+0xb8] == 0x5c4e3c0
print("callback pair -> static",hex(static),"pointer",hex(unique_ref(static)))
dest = {0: unique_ref(unique_ref(static)), 3:g, 9:vt, 10:location(init), 12:g, 13:location(fail)}
for index,va in zip([1,4,5,6,7,11,14], [0x632b660,0x632b7b0,0x632b480,0x633a380,0x633a460,0x5c87d50,0x1680c10]):
    assert windows[va]["label"].endswith(syms[index])
    body(va)
    dest[index] = unique_ref(va)
    print("GOT",hex(dest[index]),"->",hex(va),syms[index])

offsets = [r["offset"] for r in record["relocations"]]
assert len(offsets) == 15 and diff == [j for o in offsets for j in range(o,o+4)]
for k,r in enumerate(record["relocations"]):
    assert (r["width"],r["type"],r["addend"]) == (4,9 if k in (0,1,4,5,6,7,11,14) else 2,-4)
print("caller raw",len(target)-len(diff),"/",len(target),"diff runs (4 each)",offsets)


def check(code):
    refs = dict(rip(code,base))
    assert sorted(refs) == offsets
    for k,va in dest.items():
        assert refs[offsets[k]] == va
    state = refs[offsets[2]]
    assert state == refs[offsets[8]] and read(state,4) == data(once)
    assert all(code[j] == source[j] for j in range(len(code)) if j not in diff)
    return state


state = check(target)
print("13 independent fields; paired ONCE",hex(state),"initial",read(state,4).hex())
branches = {i.address:i.operands[0].imm for i in md.disasm(target,base) if i.group(cs.CS_GRP_JUMP)}
for site,to in [(0x14354a8,0x14357a3),(0x14354b8,0x14357e4),(0x14357de,0x14354be)]:
    assert branches[site] == to
    print("branch",hex(site),"->",hex(to))
for offset in offsets + [0x14354a8-base]:
    bad = bytearray(target)
    bad[offset] ^= 1
    try:
        check(bad)
    except AssertionError:
        continue
    raise ValueError(offset)
print("rejected 15 individual displacement flips and fast branch opcode flip")
