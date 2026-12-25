"""RE-002 #3929. Run at repository root with Python 3.11+, pyelftools and Capstone 5."""
import json
import struct
import tomllib
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
from elftools.elf.elffile import ELFFile


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest(node))
root = Path("src/node115-risk-spot-keyed-refresh")
for component, version in [("consensus", "0.1.16"), ("db", "0.1.17"),
                           ("risk-spot-keyed-refresh", "0.1.18")]:
    path = Path("src/node115-" + component, "vendor", "find-msvc-tools-" + version, "Cargo.toml")
    pkg = tomllib.loads(path.read_text())["package"]
    check((pkg["name"], pkg["version"]) == ("find-msvc-tools", version), component)
    print("local", component, pkg["name"], version, pkg["license"])

lock = {p["name"]: p for p in tomllib.loads((root / "Cargo.lock").read_text())["package"]}
chain = ["tikv-jemallocator", "tikv-jemalloc-sys", "cc", "find-msvc-tools"]
for parent, child in zip(chain, chain[1:]):
    check(child in lock[parent]["dependencies"], parent)
print("local", " -> ".join(k + "@" + lock[k]["version"] for k in chain))
_, sys, cc, finder = [root / "vendor" / (k + "-" + lock[k]["version"]) for k in chain]
tc = sys / "jemalloc/src/tcache.c"
header = sys / "jemalloc/include/jemalloc/internal/tcache_structs.h"
for path, terms in [
    (finder / "src/find_tools.rs", ["pub fn find_tool_with_env", "#[cfg(not(windows))]"]),
    (cc / "src/lib.rs", ['self.find_msvc_tools_find_tool(&target, msvc)',
                         'if target.env != "msvc" { return None; } ::find_msvc_tools::find_tool_with_env']),
    (sys / "Cargo.toml", ["[build-dependencies.cc]"]),
    (sys / "build.rs", ['cc::Build::new().extra_warnings(false).get_compiler()',
                        '.env("CC", compiler.path())']),
    (tc, ["nhbins < SC_NBINS ? SC_NBINS : nhbins", "n_reserved_bins * sizeof(cache_bin_info_t)",
          "base_alloc(tsdn, base, size, CACHELINE)", ">> (tcache_slow->lg_fill_div[szind] + 1)) >= 1",
          "arena_cache_bin_fill_small(tsdn, arena, cache_bin, &tcache_bin_info[binind], binind, nfill);",
          "tcache_slow->bin_refilled[binind] = true;"]),
    (header, ["uint8_t lg_fill_div[SC_NBINS]", "bool bin_refilled[SC_NBINS]"])]:
    data = path.read_bytes()
    check(all(term in " ".join(data.decode().split()) for term in terms), path.name)
    print("source", path.name, digest(data))

elf = ELFFile(BytesIO(node))
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
bss = elf.get_section_by_name(".bss")


def read(section, va, length):
    off = va - section["sh_addr"]
    check(0 <= off <= section["sh_size"] - length, "section")
    start = section["sh_offset"] + off
    return node[start:start + length]


windows = json.loads(Path("research/byte-windows/dep-native-libraries-02.json").read_bytes())
by_va = {w["start"]: w for w in windows["windows"]}
boot, gc, refill, fill, alloc = 0x63ee350, 0x63eb7a0, 0x63e9c40, 0x6362190, 0x636b370
cie = 0xca6ed8
check(read(eh, cie, 17)[4:] == bytes.fromhex("00000000017a5200017810011b"), "CIE pcrel sdata4")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
for va, fde, name in [
    (boot, 0x103d04c, "_rjem_je_tcache_boot"),
    (gc, 0x103cbd8, "tcache_gc_small"),
    (refill, 0x103cb40, "_rjem_je_tcache_alloc_small_hard"),
    (fill, 0x102e07c, "_rjem_je_arena_cache_bin_fill_small"),
    (alloc, 0x102edc4, "_rjem_je_base_alloc")]:
    w = by_va[va]
    check(w["label"].split()[-1] == name, name)
    length, back, delta, size = struct.unpack("<IIiI", read(eh, fde, 16))
    check(length >= 12 and fde + 4 - back == cie and fde + 8 + delta == va
          and va + size == w["end"], "FDE")
    body = read(text, va, size)
    s = w["source"]
    with Path(s["path"]).open("rb") as f:
        f.seek(s["offset"])
        source = f.read(s["length"])
    check(digest(body) == w["target_body_sha256"] and digest(source) == s["body_sha256"]
          and source == body, "unmasked comparison")
    print(f"{name} FDE={fde:#x} [{va:#x},{va+size:#x}) raw_diff=0 both={digest(body)}")
    decoded = list(md.disasm(body, va))
    check(sum(i.size for i in decoded) == size, "decode")
    ins.update((i.address, i) for i in decoded)

# Confirm all three references also occupy PC32 fields before source linking.
census = json.loads(Path("research/work-items/RE-002-node115-vendor-census/census.json").read_bytes())
for va, site in [(boot, 0x63ee416), (gc, 0x63eb840), (refill, 0x63e9c57)]:
    w = by_va[va]
    prior = w["prior_candidate"]
    rec = census
    for key in prior["relocations"]["pointer"]:
        rec = rec[key]
    s = prior["source"]
    body = read(text, va, w["end"] - va)
    with Path(s["path"]).open("rb") as f:
        f.seek(s["offset"])
        obj = f.read(len(body))
    check(digest(obj) == s["body_sha256"], "object hash")
    diff = [j for j, (a, b) in enumerate(zip(obj, body)) if a != b]
    fields = {r["offset"] + j for r in rec for j in range(r["width"])}
    off = site - va + ins[site].disp_offset
    relaxed = [j for j in diff if j not in fields]
    for j in relaxed:
        check((obj[j], body[j]) == (0x8b, 0x8d) and
              any(r["offset"] == j+2 and r["kind"] == 42 and
                  r.get("relaxation") == "gotpcrelx-mov-lea" for r in rec), "relaxation")
    check(any(off <= j < off + 4 for j in diff),
          "object differences")
    check(dict(offset=off, kind=2, width=4, addend=-4) in rec, "PC32")
    print(f"{site:#x} PC32+{off:#x} object={digest(obj)} differences={len(diff)} mov_to_lea={relaxed}")

for lo, hi in [(0x63ee3f0, 0x63ee41d), (0x63eb840, 0x63eb860), (0x63e9c57, 0x63e9c86)]:
    print(f"{lo:#x}", read(text, lo, hi-lo).hex())


def rip(i):
    mem = [o.mem for o in i.operands if o.type == X86_OP_MEM]
    check(len(mem) == 1 and mem[0].base == X86_REG_RIP, "RIP operand")
    return i.address + i.size + mem[0].disp


def bind(reader):
    slot = rip(ins[0x63ee416])
    check(slot == rip(ins[0x63eb840]) == rip(reader), "slot mismatch")
    check(bss["sh_addr"] <= slot <= bss["sh_addr"] + bss["sh_size"] - 8, "BSS")
    return slot


for site, dest in [(0x63ee411, alloc), (0x63e9c78, fill)]:
    i = ins[site]
    check(i.bytes[0] == 0xe8 and site + 5 + struct.unpack("<i", i.bytes[1:])[0] == dest, "call")
    print(f"call {site:#x} -> {dest:#x}")
reader = ins[0x63e9c57]
slot = bind(reader)
count = rip(ins[0x63ee400])
minimum = ins[0x63ee3f0].operands[1].imm
align = ins[0x63ee3f8].operands[1].imm
div = ins[0x63e9c65].operands[1].mem.disp
flag = ins[0x63e9c80].operands[0].mem.disp
stride = ins[0x63e9c61].operands[1].mem.scale
check(minimum == flag - div == 36 and div == ins[0x63eb847].operands[1].mem.disp
      == ins[0x63eb85c].operands[0].mem.disp, "slow arrays")
check(stride == ins[0x63eb84c].operands[1].mem.scale == ins[0x63e9c6b].operands[1].size == 2,
      "capacity stride")
print(f"nhbins={count:#x} pointer_slot={slot:#x} bytes={stride}*max(nhbins,{minimum}) align={align}")
print(f"slow lg_fill_div={div:#x} bin_refilled={flag:#x} delta={flag-div}")
bad = bytearray(reader.bytes)
bad[reader.disp_offset] += 8
changed = next(md.disasm(bytes(bad), reader.address))
try:
    bind(changed)
except ValueError as e:
    check(str(e) == "slot mismatch", "unexpected rejection")
    print(f"control {bad.hex()} -> {rip(changed):#x} rejected: {e}")
else:
    raise ValueError("accepted corrupt reader")
