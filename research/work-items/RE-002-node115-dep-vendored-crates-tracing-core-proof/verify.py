"""Static #115 tracing boundary. Both executables are only read as data."""
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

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



if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
start, peer = 0x2f1e1e0, 0x2f1dfe0
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = sha(node.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
out = Path("work/tracing-core-boundary")
subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--locked", "--offline",
                "-j2", "--release", "--manifest-path", packet / "Cargo.toml",
                "--target-dir", out, "--", "-Clink-arg=-Wl,--emit-relocs"], check=True)
src = ELFFile(open(out / "release/trace_boundary", "rb"))
dst = ELFFile(node.open("rb"))


def read(elf, va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    data = elf.stream.read(n)
    assert len(data) == n
    return data


def rels(elf):
    return {r["r_offset"]: r["r_addend"] for r in
            elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}


def target(a, n):
    return read(dst, a, n)


def word(a):
    return int.from_bytes(target(a, 8), "little")


def only(xs):
    value, = xs
    return value


R, S = rels(dst), rels(src)
sym = list(src.get_section_by_name(".symtab").iter_symbols())
report = only(s for s in sym if "trace_boundary6report17h" in s.name)
base = report["st_value"]
code = read(src, base, report["st_size"])
assert len(code) == 351
print("probe", report.name, hex(base), sha(code), code.hex())
rows = {w["start"]: w for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]}
assert start not in rows
for a in (0x2e6fce0, 0x2f1dd80, 0x2f1ea20, 0x5d00090, 0x5cffdc0,
          0x5d000d0, 0x5d004c0, 0x1680bd0, 0x1680500):
    w = rows[a]
    assert sha(target(a, w["bytes"])) == w["target_body_sha256"]
    print("registered", hex(a), w["id"], "raw-differ", w["bytes"] - w["raw_equal_bytes"],
          "reloc-bytes", w["relocation_bytes"])
    if a >= 0x5000000 or a in (0x1680bd0, 0x1680500):
        assert w["raw_equal"]

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def fde(a, n):
    # Verify indexed addresses against actual zR pcrel/sdata4 CIE and FDE.
    with open("work/index/node-115-fde.tsv") as f:
        row = only(l.split() for l in f if l.startswith(hex(a) + "\t"))
    p = int(row[4], 16)
    size, back, disp, span = struct.unpack("<IIiI", target(p, 16))
    cie = p + 4 - back
    assert target(cie + 4, 13) == bytes.fromhex("00000000017a5200017810011b")
    assert (p + 8 + disp, span, int(row[1], 16)) == (a, n, a + n)
    ins = list(md.disasm(target(a, n), a))
    assert sum(i.size for i in ins) == n
    print("FDE", hex(a), n, hex(p), target(p, size+4).hex(), "instructions", len(ins))
    return ins


def refs(ins):
    return {i.address: i.address+i.size+i.disp for i in ins
            if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                   for o in i.operands)}


def event(line):
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core/src/proc_macros_support.rs"
    name = b"event " + path + b":" + str(line).encode()
    ro = dst.get_section_by_name(".rodata")
    assert ro.data().count(name) == 1
    addr = ro["sh_addr"] + ro.data().index(name)
    meta = only(k-16 for k, v in R.items() if v == addr and word(k+8) == len(name))
    site = R[meta+64]
    assert R[site] == meta and target(site+16, 8) == b"\xff"+bytes(7)
    assert word(meta+56) == 1 and target(R[R[meta+48]], 7) == b"message"
    assert target(R[meta+96], len(path)) == path and word(meta+104) == len(path)
    paths = {ro["sh_addr"]+m.start() for m in re.finditer(re.escape(path), ro.data())}
    loc = only(k for k, v in R.items() if v in paths
               and word(k+8) == len(path) and word(k+16) == (5 << 32) + line)
    print("event line", line, "meta/site/Location", hex(meta), hex(site), hex(loc))
    return site, loc


# Derive placements without decoding the measured function.
P = fde(peer, 498)
x = refs(P)
prior, prior_loc = event(9)
site, loc = event(14)
assert x[0x2f1e038] == prior+16 and x[0x2f1e1a2] == prior and x[0x2f1e1c0] == prior_loc
level, enabled, register, expect = (x[i] for i in (0x2f1e024, 0x2f1e058, 0x2f1e1a9, 0x2f1e1cc))
assert word(R[level]) == 5
assert (R[enabled], R[register], R[expect]) == (0x5cffdc0, 0x5d000d0, 0x1680bd0)
dispatch = only(i.operands[0].imm for i in P if i.mnemonic == "call"
                and i.operands[0].type == cs.CS_OP_IMM)
assert dispatch == 0x5d004c0
fmt, vt, panic = (x[i] for i in (0x2f1e0fd, 0x2f1e13c, 0x2f1e1b9))
assert target(vt, 24) == struct.pack("<QQQ", 0, 16, 8) and R[vt+24] == 0x5d00090
assert fmt == 0x2f1dd80
debug, template, write = refs(fde(fmt, 61)).values()
assert debug == 0x2f1ea20 and target(template, 2) == b"\xc0\0" and R[write] == 0x1680500
strings = [target(v, 11) for v in refs(fde(debug, 253)).values()]
for field in (b"ErrorObject", b"code", b"message", b"data"):
    assert any(s.startswith(field) for s in strings)
print("peer formatter -> Debug, template, fmt::write", hex(debug), hex(template), hex(R[write]))
print("peer GOT", [(hex(k), hex(R[k])) for k in (level, enabled, register, expect)])

# Extract real ELF relocations, validating the probe linker inputs as well
# as the final source instruction destinations (including GOT indirection).
rel = src.get_section_by_name(".rela.text")
table = src.get_section(rel["sh_link"])
fields = {}
for r in rel.iter_relocations():
    off = r["r_offset"] - base
    if not 0 <= off < len(code):
        continue
    kind = r["r_info_type"]
    symbol = table.get_symbol(r["r_info_sym"])
    dest = base + off + 4 + struct.unpack_from("<i", code, off)[0]
    resolved = S[dest] if kind == 9 else dest
    assert resolved == symbol["st_value"] + r["r_addend"] + 4
    name = symbol.name or src.get_section(symbol["st_shndx"]).name
    fields[off] = (kind, resolved, name, r["r_addend"])
assert len(fields) == 14
ss = only(s["st_value"] for s in sym if "6report10__CALLSITE17h" in s.name)
assert S[S[ss]+64] == ss
assert read(src, S[ss], 16) == target(R[site], 16)
for off in (35, 57, 81, 306):
    assert fields[off][1] == ss + (16 if off == 35 else 0)
for off, label in [(15, "MAX_LEVEL"), (66, "__is_enabled"), (279, "get_default"),
                   (312, "DefaultCallsite8register"), (347, "expect_failed")]:
    assert label in fields[off][2]
v = fields[204][1]
assert read(src, v, 24) == target(vt, 24)
assert any(s["st_value"] == S[v+24] and "Arguments" in s.name and "6record" in s.name for s in sym)
assert read(src, fields[329][1], 34) == target(panic, 34) == b"FieldSet corrupted (this is a bug)"
assert read(src, fields[336][1]+16, 8) == target(loc+16, 8)
assert any(s["st_value"] == fields[150][1] and "Display" in s.name for s in sym)
# Preserve the negative helper comparison separately from caller credit.
f = fields[150][1]
adapter = read(src, f, 61)
print("probe Display", hex(f), adapter.hex())
for r in rel.iter_relocations():
    if f <= r["r_offset"] < f+61:
        symref = table.get_symbol(r["r_info_sym"])
        print("Display RELA", r["r_offset"]-f, r["r_info_type"],
              symref.name or src.get_section(symref["st_shndx"]).name, r["r_addend"])
print("Display target", target(fmt, 61).hex(), "raw differences",
      [i for i, (a, b) in enumerate(zip(adapter, target(fmt, 61))) if a != b])
msg = read(src, fields[162][1], 46)
assert msg[0] == 43 and msg[-2:] == b"\xc0\0"
ro = dst.get_section_by_name(".rodata")
assert ro.data().count(msg) == 1
literal = ro["sh_addr"] + ro.data().index(msg)
plan = {15: level, 35: site+16, 57: site, 66: enabled, 81: site,
        150: fmt, 162: literal, 204: vt, 279: dispatch, 306: site,
        312: register, 329: panic, 336: loc, 347: expect}
assert plan.keys() == fields.keys()
for off, dest in plan.items():
    kind, addr, name, addend = fields[off]
    assert kind == (9 if off in (15, 66, 312, 347) else 4 if off == 279 else 2)
    print("RELA", off, kind, name, addend, hex(addr), "predict", hex(dest))

# Compare signed fields as integers. Neither image is rewritten.
instructions = fde(start, len(code))
ins = {i.address: i for i in instructions}
pending, seen = [start], set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = ins[pc]
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic not in ("ret", "jmp") and pc != start+345:
        pending.append(pc+i.size)
assert seen == ins.keys() and ins[start+345].mnemonic == "call"
assert {i.address+i.disp_offset-start for i in instructions if i.address in refs(instructions)} == plan.keys()-{279}
assert ins[start+278].mnemonic == "call"
actual = target(start, len(code))
slots = {o+j for o in plan for j in range(4)}
delta = [i for i, (a, b) in enumerate(zip(actual, code)) if a != b]
print("target", sha(actual), actual.hex())
print("raw", len(code)-len(delta), "differences", delta)
assert set(delta) <= slots and len(slots) == 56


def errors(data, placement):
    return [o for o, d in placement.items()
            if struct.unpack_from("<i", data, o)[0] != d-(start+o+4)]


assert not errors(actual, plan)
for off in plan:
    assert errors(actual, {**plan, off: plan[off]+1}) == [off]
print("reachable", len(seen), "nonfields 295/295, fields 14/14 (56 bytes), shifted controls 14/14")
for off, wrong in [(306, prior), (336, prior_loc), (279, 0x5d00300), (312, enabled)]:
    assert errors(actual, {**plan, off: wrong}) == [off]
    print("rejected substitution", off, hex(wrong))
# Test the registration binding on a damaged copy of the actual RELA record.
dyn = dst.get_section_by_name(".rela.dyn")
index = only(i for i, r in enumerate(dyn.iter_relocations()) if r["r_offset"] == register)
raw = read(dst, dyn["sh_addr"] + index*dyn["sh_entsize"], 24)


def valid_registration(data):
    addr, info, addend = struct.unpack("<QQq", data)
    return addr == register and info == 8 and addend == 0x5d000d0


assert valid_registration(raw)
bad = bytearray(raw)
bad[16] ^= 1
assert not valid_registration(bad)
print("rejected corrupt registration RELA", raw.hex(), bad.hex())
