"""Offline #115 getrandom placement, with the measured body held out."""
import hashlib
import io
import json
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
P = Path(__file__).resolve().parent
NET = Path("src/net-utils")
V = NET / "vendor"
W = Path("work/local23-cfg-if")
D = W / "release/deps"
A = 0x17718f0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda x: hashlib.sha256(x).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == SHA
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN"
print("node115", SHA, "pyelftools", elftools.__version__, "capstone", cs.__version__)
for name in ("node115-vendor-inventory/inventory", "build-provenance/provenance-115"):
    record = (P.parent / ("RE-002-" + name + ".json")).read_text()
    assert SHA in record
for crate in ("cfg-if", "getrandom"):
    for prefix in ("z_vendor/", "z_forks/"):
        assert (prefix + crate + "/").encode() not in node
print("no direct vendor/fork paths for cfg-if or getrandom")
rows = json.loads(Path("research/catalogue/byte-coverage.json").read_text())["windows"]
row, = [r for r in rows if r["start"] == A]
assert row["id"] == "node115-vendor-17718f0"
print("registry", row["id"], row["raw_equal_bytes"], row["bytes"])
del rows

def run(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE)

print(run("rustc", "+1.95.0", "-Vv").decode().strip())
assert b"host: x86_64-unknown-linux-gnu" in run("rustc", "+1.95.0", "-Vv")
for crate in ("cfg-if-1.0.5", "getrandom-0.2.17", "libc-0.2.191"):
    root = V / crate
    vcs = json.loads((root / ".cargo_vcs_info.json").read_text())["git"]["sha1"]
    print(crate, vcs, "manifest/lib", *(sha((root / f).read_bytes()) for f in ("Cargo.toml", "src/lib.rs")))
print("lock", sha((NET / "Cargo.lock").read_bytes()))
W.mkdir(parents=True, exist_ok=True)
cmd = ["cargo", "+1.95.0", "build", "--manifest-path", str(NET / "Cargo.toml"),
       "--features", "profiled-lock", "--release", "--offline", "--locked", "-j2", "--target-dir", str(W)]
print(*cmd)
with (W / "cargo.log").open("w") as log:
    subprocess.run(cmd, check=True, stdout=log, stderr=log)
for crate, features in (("cfg-if", []), ("getrandom", ["std"])):
    fp, = (W / "release/.fingerprint").glob(crate + "-*/lib-*.json")
    assert json.loads(json.loads(fp.read_text())["features"]) == features
    print(crate, "features", features)
dep, = D.glob("getrandom-*.d")
assert "linux_android_with_fallback.rs" in dep.read_text()
lib, = D.glob("libgetrandom-*.rlib")
member, = [x for x in run("ar", "t", lib).decode().splitlines() if x.endswith(".o")]
obj = ELFFile(io.BytesIO(run("ar", "p", lib, member)))

def body(o):
    s, = [s for s in o.iter_sections() if s.name.startswith(".text._ZN9getrandom3imp15getrandom_inner17")]
    rel = o.get_section_by_name(".rela" + s.name)
    tab = o.get_section(rel["sh_link"])
    print(s.name, len(s.data()), sha(s.data()), s.data().hex())
    return s, [(r, tab.get_symbol(r["r_info_sym"])) for r in rel.iter_relocations()]

source, fields = body(obj)
raw = source.data()
assert len(fields) == 27 and len(raw) == 748
# Vary only the extra cfg in two direct builds using the graph's actual externs.
for disable in (False, True):
    cmd = ["rustc", "+1.95.0", "--crate-type", "lib", "--crate-name", "getrandom",
           "--edition", "2018", "-Copt-level=3", "--cfg", 'feature="std"']
    if disable:
        cmd += ["--cfg", 'feature="linux_disable_fallback"']
    for crate in ("cfg_if", "libc"):
        path, = D.glob("lib" + crate + "-*.rlib")
        cmd += ["--extern", f"{crate}={path}"]
    cmd += [f"--emit=obj={W}/case.o,dep-info={W}/case.d", str(V / "getrandom-0.2.17/src/lib.rs")]
    print(*cmd)
    run(*cmd)
    choice = "linux_android.rs" if disable else "linux_android_with_fallback.rs"
    assert choice in (W / "case.d").read_text()
    print("selected", choice, sha((V / "getrandom-0.2.17/src" / choice).read_bytes()))
    case = ELFFile(io.BytesIO((W / "case.o").read_bytes()))
    section, refs = body(case)
    if disable:
        assert len(section.data()) == 140
        for r, sym in refs:
            print("disabled", r["r_offset"], r["r_info_type"], sym.name, r["r_addend"])
        assert {s.name for _, s in refs} == {"syscall", "__errno_location"}
    else:
        assert section.data() == raw
        assert [(r["r_offset"], r["r_info_type"], r["r_addend"], s.name if r["r_info_type"] == 9 else "")
                for r, s in refs] == [(r["r_offset"], r["r_info_type"], r["r_addend"], s.name if r["r_info_type"] == 9 else "")
                                      for r, s in fields]

def sec(name):
    return elf.get_section_by_name(name)

def read(name, va, size):
    s = sec(name)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    i = s["sh_offset"] + off
    return node[i:i+size]

def fde(addr):
    # Decode the actual pcrel/sdata4 record. Index only locates it.
    with open("work/index/node-115-fde.tsv") as f:
        line = next(l for l in f if l.startswith(hex(addr) + "\t"))
    pos = int(line.split()[4], 16)
    n, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", pos, 16))
    assert pos + 8 + delta == addr and addr + size == int(line.split()[1], 16)
    return pos, pos + 4 - back, read(".eh_frame", pos, n+4), size

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def rip(addr, mnemonic):
    assert not A <= addr < A+748
    ins = next(md.disasm(read(".text", addr, 15), addr))
    assert ins.mnemonic == mnemonic
    op, = [o for o in ins.operands if o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    dst = ins.address + ins.size + op.mem.disp
    print(hex(addr), ins.bytes.hex(), ins.mnemonic, ins.op_str, "=>", hex(dst))
    return dst

got = {}
relative = {}
dyn = sec(".dynsym")
for r in sec(".rela.dyn").iter_relocations():
    if r["r_info_type"] == 6:
        assert r["r_addend"] == 0
        got.setdefault(dyn.get_symbol(r["r_info_sym"]).name, []).append(r["r_offset"])
    elif r["r_info_type"] == 8:
        relative[r["r_offset"]] = r["r_addend"]
slot, = [k for k, v in relative.items() if v == A]
for start, call in [(0x5bb9340, 0x5bb93a4), (0x5bb9850, 0x5bb987c), (0x5bbba70, 0x5bbba80)]:
    assert start <= call < start + fde(start)[3] and rip(call, "call") == slot

# Occupied bytes outside the measured routine. At +48 the seed has
# an atomic state byte; even without tail padding this excludes +48.
assert fde(0x1770b40)[3] == 82 and fde(0x1770ba0)[3] == 248
g = rip(0x1770b4e, "mov")
assert g == rip(0x1770bcc, "xor")
base = relative[g]
assert read(".text", 0x1770b59, 5).hex() == "f00fb05130"
assert read(".text", 0x1770b7e, 15).hex() == "0f1151200f1149100f1101c6413002"
end = rip(0x2e57645, "movzx")
print("seed", hex(base), "state", hex(base+48), "next cache", hex(end))
old = json.loads((P.parent / "RE-002-node115-rand-link/linked-comparison.json").read_text())
lo = sec(".bss")["sh_addr"]
hi = min(old["globals"]["bss"]) - 8
assert sha(raw) == old["mutex_uncredited"]["source_sha256"]
assert hi in relative.values() and sec(".bss")["sh_type"] == "SHT_NOBITS"
anchors = set(v for v in relative.values() if lo <= v <= hi)
used = anchors | {rip(0x154c71d, "lock xadd"), rip(0x4479319, "movzx"),
                  rip(0x161a092, "mov"), end} | set(range(base, base+49))
mutex, = {obj.get_section(s["st_shndx"]).name for _, s in fields
          if isinstance(s["st_shndx"], int) and "MUTEX" in obj.get_section(s["st_shndx"]).name}
m = obj.get_section_by_name(mutex)
size, align = m["sh_size"], m["sh_addralign"]
assert (size, align, m["sh_type"]) == (40, 8, "SHT_NOBITS")
def available(blocked):
    return [a for a in range(lo, hi-size+1, align) if blocked.isdisjoint(range(a, a+size))]
print("BSS interval", hex(lo), hex(hi), "anchors", *map(hex, sorted(anchors)))
assert set(available(anchors)) == {t[1] for t in old["mutex_uncredited"]["trials"]}
lock, = available(used)
assert lock == base+56 and lock+size == end
print("BSS", len(available(anchors)), "->", hex(lock))
data = sec(".data")
words = [data["sh_addr"]+i for i in range(0, data["sh_size"]-15, 8)
         if data.data()[i:i+16] == b"\xff"*16]
assert len(words) == 2
assert fde(0x63b6e90)[3] == 39
writer = rip(0x63b6eaf, "mov")
assert writer in words and rip(0x634edb5, "lea") == writer+8
pair, = set(words)-{writer}
print("sentinels", *map(hex, words), "->", hex(pair))

# Calculate each expected field from the compiler relocation alone.
def resolve(r, sym):
    if r["r_info_type"] == 9:
        address, = got[sym.name]
        return sym.name, address
    assert r["r_info_type"] == 2
    s = obj.get_section(sym["st_shndx"])
    name = s.name
    if name == mutex:
        return name, lock
    if name.startswith(".data."):
        assert s.data() == b"\xff"*8 and s["sh_addralign"] == 8
        assert "HAS_GETRANDOM" in name or "get_rng_fd2FD" in name
        return name, pair + (8 if "get_rng_fd2FD" in name else 0)
    assert name.startswith(".rodata")
    literal = s.data()[sym["st_value"]:][:sym["st_size"]]
    assert literal in (b"/dev/random\0", b"/dev/urandom\0")
    ro = sec(".rodata")
    assert ro.data().count(literal) == 1
    return sym.name + "=" + repr(literal), ro["sh_addr"] + ro.data().index(literal)

parts = []
cursor = 0
offsets = []
for r, sym in fields:
    name, dest = resolve(r, sym)
    off = r["r_offset"]
    assert cursor <= off and raw[off:off+4] == bytes(4) and r["r_addend"] == -4
    value = struct.pack("<i", dest + r["r_addend"] - (A+off))
    print("rela", hex(off), r["r_info_type"], name, r["r_addend"], hex(dest), value.hex())
    parts.extend([raw[cursor:off], value])
    offsets.append(off)
    cursor = off+4
prediction = b"".join(parts + [raw[cursor:]])
print("prediction", sha(prediction), prediction.hex())

# Only now compare with the held-out body. No normalization.
pos, cie, record, n = fde(A)
target = read(".text", A, n)
assert sha(target) == row["target_body_sha256"]
assert prediction == target and n == len(raw)
diffs = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
assert len(diffs) == 108 and len(raw)-len(diffs) == row["raw_equal_bytes"]
print("raw unequal", len(diffs), "offsets", *map(hex, diffs))
print("exact", n, "of", n, "after", len(offsets), "relocations")
insns = {i.address: i for i in md.disasm(prediction, A)}
assert sum(i.size for i in insns.values()) == n
assert offsets == [i.address-A+i.disp_offset for i in insns.values()
                   if any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)]
pending = [A]
seen = set()
branches = []
while pending:
    va = pending.pop()
    if va in seen:
        continue
    seen.add(va)
    i = insns[va]
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.x86.X86_OP_IMM
        j = i.operands[0].imm
        pending.append(j)
        branches.append((va-A, j-A))
    if i.mnemonic not in ("ret", "jmp", "ud2"):
        pending.append(va+i.size)
print("CFG reached", len(seen), "/", len(insns), "branches", sorted(branches))
assert all(i.mnemonic == "nop" for va, i in insns.items() if va not in seen)

eh = obj.get_section_by_name(".eh_frame").data()
rels = obj.get_section_by_name(".rela.eh_frame")
tab = obj.get_section(rels["sh_link"])
rel, = [r for r in rels.iter_relocations()
        if obj.get_section(tab.get_symbol(r["r_info_sym"])["st_shndx"]).name == source.name]
assert rel["r_info_type"] == 2 and rel["r_addend"] == 0
i = rel["r_offset"] - 8
length = struct.unpack_from("<I", eh, i)[0] + 4
original = eh[i:i+length]
assert eh[:24] == read(".eh_frame", cie, 24)
assert original[12:] == record[12:len(original)] and record[len(original):] == bytes(4)
print("CIE", hex(cie), eh[:24].hex(), "object FDE", original.hex(), "PC32 at", hex(i+8))
print("target FDE", hex(pos), record.hex(), "range+CFI equal", length-12, "extra zero bytes", len(record)-length)

def check(observed):
    if observed != prediction:
        raise ValueError("different body")

check(target)
for off in offsets + [0]:
    corrupt = bytearray(target)
    corrupt[off] ^= 1
    try:
        check(corrupt)
    except ValueError:
        continue
    raise AssertionError(off)
# Removing an independent peer must destroy uniqueness.
assert len(available(used-{end})) > 1
assert len(available(used-set(range(base+1, base+49)))) > 1
# Corrupt the cache load's displacement in memory, then repeat elimination.
cache = bytearray(read(".text", 0x2e57645, 7))
cache[3] ^= 8
bad = next(md.disasm(bytes(cache), 0x2e57645))
bad_end = bad.address + bad.size + bad.operands[1].mem.disp
alternates = available((used-{end}) | {bad_end})
assert len(alternates) != 1 or alternates[0] != lock
print("corrupt peer", cache.hex(), hex(bad_end), "remaining", list(map(hex, alternates)))
print("rejected", len(offsets), "field flips and one opcode flip; both peer ablations ambiguous")
