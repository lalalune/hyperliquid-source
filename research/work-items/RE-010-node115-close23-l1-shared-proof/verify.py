"""Offline Rust relocation and unwind comparison. Run from repository root."""
import csv
import hashlib
import io
import json
import re
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob), "capstone", cs.__version__, "pyelftools", elftools.__version__)
node = ELFFile(io.BytesIO(blob))
from functools import cache
section = cache(node.get_section_by_name)
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
rows = {r["start"]: r for r in windows}
with open("work/index/node-115-fde.tsv") as f:
    frames = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def read(name, va, n):
    s = section(name)
    off = va - s["sh_addr"]
    assert 0 <= off <= s.data_size - n
    pos = s["sh_offset"] + off
    return blob[pos:pos+n]


def anchor(va):
    row = rows[va]
    assert int(frames[va]["end_va"], 16) == row["end"]
    assert sha(read(".text", va, row["bytes"])) == row["target_body_sha256"]
    print("anchor", hex(va), row["id"], row["bytes"])
    return va


def one(items):
    result, = items
    return result


rel = {a: v for a, t, v in struct.iter_unpack("<QQq", section(".rela.dyn").data()) if t == 8}


def slot(value, name, links=rel):
    s = section(name)
    return one(a for a, v in links.items() if v == value and
               s["sh_addr"] <= a < s["sh_addr"] + s.data_size)


cmd = ["rustc", "+1.95.0"]
print(subprocess.check_output(cmd + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp).resolve() / "select.o"
    builds = []
    for _ in range(2):
        subprocess.run(cmd + ["--edition=2021", "--crate-type=lib", "-O", "--emit=obj",
                              "select.rs", "-o", path], cwd=here, check=True)
        builds.append(path.read_bytes())
    assert builds[0] == builds[1]
obj = ELFFile(io.BytesIO(builds[0]))
sec = obj.get_section_by_name
data = lambda name: sec(name).data()


def fields(name):
    for r in sec(".rela" + name).iter_relocations():
        sym = sec(".symtab").get_symbol(r["r_info_sym"])
        assert sym["st_value"] == 0
        yield (r["r_offset"], r["r_info_type"],
               sym.name or obj.get_section(sym["st_shndx"]).name, r["r_addend"])


base = 0x46f3fc0
wrapper = 0x46f40b0
ro = ".data.rel.ro"
# Bind thunk roles by the ordered pair of independent registered callback extents.
callbacks = [0x46e7e30, 0x46dc4d0]
vt = slot(callbacks[0], ro) - 24
assert slot(callbacks[1], ro) == vt + 32
vname = one(s.name for s in obj.iter_sections() if s.name.startswith(ro) and s.data_size == 40)
assert read(ro, vt, 40) == data(vname)
places = {vname: vt}
code = {".text.select_chain": base, ".text.exempt": wrapper}
for (off, kind, name, add), va in zip(fields(vname), callbacks, strict=True):
    assert (kind, add, rel[vt+off]) == (1, 0, va)
    code[name] = va
    print("vtable", hex(vt), off, "R64", name, hex(va))

# Bind the three compiler Location objects by file and coordinates.
lo = section(ro)["sh_addr"]
hi = lo + section(ro).data_size
ro_start = section(".rodata")["sh_addr"]
ro_end = ro_start + section(".rodata").data_size
for s in obj.iter_sections():
    if not s.name.startswith(ro) or s.data_size != 24:
        continue
    off, kind, string, add = one(fields(s.name))
    assert (off, kind) == (0, 1)
    size, line, col = struct.unpack_from("<QII", s.data(), 8)
    file = data(string)[add:add+size]
    if file == b"select.rs":
        # Source metadata association from chain_ext.rs and RE-015.
        file, line, col = b"l1/src/chain_ext.rs", 109, 29
    else:
        assert file.endswith(b"/library/std/src/sync/once.rs")
        file = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
    candidates = [a for a, v in rel.items()
                  if lo <= a <= hi-24
                  and ro_start <= v <= ro_end-len(file)
                  and read(ro, a, 24) == struct.pack("<QQII", 0, len(file), line, col)
                  and read(".rodata", v, len(file)) == file]
    places[s.name] = min(a for a in candidates if a > vt)
    print("matching records", len(candidates))
    print("Location", line, col, hex(places[s.name]), hex(rel[places[s.name]]))

# Follow each Rust static through its fn-pointer shim to the declared initializer.
init = {"sandbox": anchor(0x46e7ff0), "testnet": anchor(0x46e87c0),
        "mainnet": anchor(0x46e83c0), "extended": anchor(0x46e7ec0)}
statics = {}
for s in obj.iter_sections():
    if not s.name.startswith(".data._"):
        continue
    off, kind, shim, add = one(fields(s.name))
    assert (off, kind, add) == (0, 1, 0)
    pos, kind, symbol, add = one(fields(shim))
    assert (pos, kind, add) == (2, 9, -4) and data(shim) == bytes.fromhex("ff2500000000")
    addr = slot(init[symbol], ".data")
    assert read(".data", addr, 32) == s.data() and s.data()[24] == 3
    statics[s.name] = symbol
    print(symbol, hex(addr), "R64 via", shim, data(shim).hex(), "GOTPCREL", hex(init[symbol]))
assert set(statics.values()) == set(init)

# Search for a table whose four PC32 entries land at the compiled case labels.
jt = ".rodata.select_chain"
jumps = []
for off, kind, name, add in fields(jt):
    assert (off, kind, name) == (4*len(jumps), 2, ".text.select_chain")
    jumps.append(base + add - off)
rd = section(".rodata")
start = rd["sh_addr"]
words = memoryview(rd.data()).cast("i")
table = one(start+4*i for i, x in enumerate(words) if start+4*i+x == jumps[0]
            and all(start+4*i+words[i+j] == v for j, v in enumerate(jumps)))
places[jt] = table
print("table", hex(table), read(".rodata", table, 16).hex(), *map(hex, jumps))
literal = one(n for _, t, n, _ in fields(".text.select_chain") if n.startswith(".rodata.."))
assert data(literal) == b"invalid chain"
hits = [start+m.start() for m in re.finditer(data(literal), rd.data())]
assert len(hits) == 2
places[literal] = min(hits, key=lambda a: abs(a-table))
print("literal candidates", *map(hex, hits), "nearest table", hex(places[literal]))
for name in code:
    for _, kind, symbol, _ in fields(name):
        if kind == 9 and symbol not in places:
            dest = base if symbol == "select_chain" else anchor(one(
                r["start"] for r in windows if r["label"].endswith(" "+symbol)))
            places[symbol] = slot(dest, ".got")
            print("GOT", hex(places[symbol]), hex(dest), symbol)


def predict(links):
    targets = dict(places)
    targets.update({s: slot(init[n], ".data", links) for s, n in statics.items()})
    for name, va in code.items():
        for off, kind, sym, add in fields(name):
            assert kind in (2, 9)
            yield va, off, kind, sym, add, struct.pack("<i", targets[sym]+add-va-off)


predicted = list(predict(rel))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
eh = data(".eh_frame")
for name, va in code.items():
    raw = data(name)
    target = read(".text", va, len(raw))
    row = rows[va]
    assert row["bytes"] == len(raw) and sha(target) == row["target_body_sha256"]
    assert int(frames[va]["end_va"], 16) == va+len(raw)
    print(hex(va), row["component"], "catalogue", row["raw_equal_bytes"], "object",
          sum(x == y for x, y in zip(raw, target)), "/", len(raw), raw.hex())
    # Compare slices without writing either instruction stream.
    cursor = 0
    for addr, off, kind, sym, add, value in predicted:
        if addr != va:
            continue
        assert cursor <= off and raw[cursor:off] == target[cursor:off]
        assert raw[off:off+4] == bytes(4) and value == target[off:off+4]
        print(hex(off), {2:"PC32", 9:"GOTPCREL"}[kind], sym, add, value.hex())
        cursor = off+4
    assert raw[cursor:] == target[cursor:]
    ins = list(md.disasm(target, va))
    boundaries = {i.address for i in ins}
    assert sum(i.size for i in ins) == len(raw)
    assert all(i.operands[0].imm in boundaries for i in ins
               if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM)
    if va == base:
        assert set(jumps) <= boundaries and any(i.mnemonic == "jmp" and i.op_str == "rax" for i in ins)
    if va in callbacks:
        assert any(i.mnemonic == "call" and i.op_str == "qword ptr [rbx]" for i in ins)
    # FDE PC32, body length and CFI, permitting only trailing DW_CFA_nop padding.
    fde = int(frames[va]["fde_va"], 16)
    size, back, delta, length = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde+4-back
    assert read(".eh_frame", cie, 24) == eh[:24] and eh[16] == 0x1b
    assert fde+8+delta == va and length == len(raw)
    idx = one(o for o,t,n,a in fields(".eh_frame") if (t,n,a) == (2,name,0))-8
    count, ptr, _, span = struct.unpack_from("<IIiI", eh, idx)
    assert ptr == idx+4 and span == length
    cfi = read(".eh_frame", fde+16, size-12)
    assert cfi.rstrip(b"\0") == eh[idx+16:idx+4+count].rstrip(b"\0")
    print("FDE", hex(fde), length, cfi.hex(), "equal")

for site in (0x2c68da5, 0x55f3f45, 0x55f42bd):
    call = one(md.disasm(read(".text", site, 6), site))
    assert call.mnemonic == "call" and call.operands[0].mem.base == cs.x86.X86_REG_RIP
    assert site+6+call.disp == slot(wrapper, ".got")
    print("caller", hex(site), call.bytes.hex(), hex(site+6+call.disp))
bad = rel.copy()
x, y = (slot(init[n], ".data") for n in ("sandbox", "testnet"))
bad[x], bad[y] = bad[y], bad[x]
failed = [(v,o) for v,o,_,_,_,b in predict(bad) if read(".text", v+o, 4) != b]
assert len(failed) == 8 and all(v == base for v,_ in failed)
print("swapped initializer addends rejected at", *[hex(o) for _,o in failed])
print("PASS", len(predicted), "text relocations", sum(len(data(n)) for n in code), "bytes")
