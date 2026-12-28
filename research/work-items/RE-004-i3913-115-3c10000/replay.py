"""Static #115 receiver cross-check. Run from repository root with Python -I."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("requires assertions")
sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path("artifacts/node/115/hl-node")
with node.open("rb") as stream:
    b = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
digest = sha(b)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
target = 0x3c10000
hdr = 0xb9ea40
assert b[hdr:hdr+4].hex() == "011b033b"
count, = struct.unpack_from("<I", b, hdr+8)
wanted = {target, 0x197a6c0, 0x22e6790, 0x2926290, 0x2221430, 0x220a3f0,
          0x3ee69c0, 0x241a3c0, 0x593be40, 0x593cad0, 0x3c0e500}
bounds = {}
for start, ptr in struct.iter_unpack("<ii", b[hdr+12:hdr+12+8*count]):
    start += hdr
    if start in wanted:
        p = hdr + ptr
        delta, size = struct.unpack_from("<iI", b, p+8)
        assert p+8+delta == start
        bounds[start] = size
assert bounds.keys() == wanted and bounds[target] == 4750

def code(a, n):
    return b[a-4096:a-4096+n]

if sys.argv[1:] == ["before"]:
    index = json.loads(Path("research/byte-windows.json").read_text())
    shard = "research/byte-windows/fees-spot-volume.json"
    assert shard in index["shards"]
    w, = [x for x in json.loads(Path(shard).read_text())["windows"] if x["start"] == target]
    raw = code(target, bounds[target])
    for x in (w["prior_candidate"], w):
        s = x["source"]
        path = Path(s["path"])
        assert path.parent.parent == Path("research/work-items") and s["offset"] == 0
        body = path.read_bytes()
        assert len(body) == len(raw) == x["end"]-target == s["length"]
        assert sha(body) == s["body_sha256"] and sha(raw) == x["target_body_sha256"]
        print(path, sha(body), "target", sha(raw), "raw differences",
              sum(a != c for a, c in zip(body, raw)), "/", len(raw))
    assert body == raw
    for file in ("RE-001-node115-identity-gate-scopes/other-owner.tsv",
                 "RE-001-node115-ownership-rules/effects.tsv"):
        with (Path("research/work-items") / file).open() as rows:
            print(next(line.strip() for line in rows if "0x3c10000" in line.split("\t")))
    sys.exit()
assert not sys.argv[1:]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for a, n in sorted(bounds.items()):
    print("FDE", hex(a), hex(a+n), sha(code(a, n)))
    ins.update((i.address, i) for i in md.disasm(code(a, n), a))
assert sum(target <= a < target+4750 for a in ins) == 1001

def show(a):
    i = ins[a]
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i

def rip(i):
    m = i.operands[-1].mem
    assert i.reg_name(m.base) == "rip"
    return i.address + i.size + m.disp

def field(a, reg):
    i = show(a)
    m = i.operands[-1].mem
    assert i.reg_name(m.base) == reg and not m.index
    return m.disp

def imm(a):
    i = show(a)
    assert i.operands[-1].type == capstone.CS_OP_IMM
    return i.operands[-1].imm

def key(a, length):
    addr = rip(show(a))
    k = b[addr:addr+length].decode("ascii")
    print(hex(addr), length, k)
    return k

# ELF64 .rela.dyn, R_X86_64_RELATIVE, and the first RW load.
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", b[0x6be8:0x6be8+1457352]) if t == 8}
desc = rip(show(0x197ac86))
length, = struct.unpack_from("<Q", b, desc-8192+8)
name = b[rel[desc]:rel[desc]+length]
assert name == b"struct SpotClearinghouse with 14 elements"
print(hex(desc), hex(rel[desc]), name.decode())
reader = []
for a, i in ins.items():
    if 0x197d1eb <= a <= 0x197d845 and i.op_str.startswith("rax, [rip -"):
        assert ins[a+7].op_str == "qword ptr [rsp + 0x70], rax"
        assert ins[a+12].op_str.startswith("qword ptr [rsp + 0x78], ")
        reader.append(key(a, imm(a+12)))
assert imm(0x22e67bc) == imm(0x22e67ef) == len(reader) == 14
writer = [key(a, imm(a+7)) for a in (0x22e680a, 0x22e6848, 0x22e6881, 0x22e69e8, 0x22e6a29)]
for call, site in zip((0x22e6a70, 0x22e6a8c, 0x22e6aa8, 0x22e6ac4, 0x22e6ae0,
                       0x22e6afc, 0x22e6b14, 0x22e6b2c, 0x22e6b47),
                      (0x233b26e, 0x233a1d6, 0x2339e2f, 0x233abbe, 0x233a761,
                       0x2339887, 0x2339b7e, 0x2339f61, 0x2339c91)):
    start = imm(call)
    for i in md.disasm(code(start, 80), start):
        ins[i.address] = i
    writer.append(key(site, imm(site + (10 if site == 0x2339e2f else 7))))
assert len(set(reader)) == 14 and sorted(reader) == sorted(writer)
assert writer[:2] == ["meta", "user_states"]
print("reader/writer 14 distinct keys equal")
show(0x22e67a0)
meta = field(0x22e6828, "r14")
users = field(0x22e6862, "r14")
assert imm(0x22e6832) == 0x2926290 and imm(0x22e686f) == 0x2221430
show(0x29262a1)
assert key(0x2926311, imm(0x2926318)) == "spot_infos"
show(0x2926337)
assert imm(0x292633a) == 0x220a3f0
sets = {}
for a in (0x29265a9, 0x2926612):
    sets[key(a+7, imm(a+19))] = meta + field(a, "r14")
    assert imm(a+27) == 0x293dc80

for a in (0x3c1005e, 0x3c1007c, 0x3c10217, 0x3c10c59, 0x3c10dbd, 0x3c10e7a,
          0x3c10c69, 0x3c10c75, 0x3c10cdc, 0x3c10ce2, 0x3c10ce7, 0x3c10ced,
          0x3c10d34, 0x3c10d39, 0x3c10d4c, 0x3c10d63):
    show(a)
assert [i.address for i in ins.values() if target <= i.address < target+4750
        and i.op_str.startswith("qword ptr [rsp],")] == [0x3c1005e]
assert imm(0x3c10cf2) == imm(0x3c10ee7) == 0x3ee69c0
assert imm(0x3c10052) == imm(0x220a414) == 5
expected = [meta, meta+field(0x220a409,"rdx"), meta+field(0x220a40d,"rdx"),
            sets["liquid_base_tokens"], sets["liquid_quote_tokens"], users,
            users+field(0x2221447,"rdx"), users+field(0x222144b,"rdx"),
            imm(0x2221502), field(0x2221578,"r14")]
seen = [field(a,"rdi") for a in (0x3c10047, 0x3c1004b, 0x3c10024)]
seen += [field(0x3c1021b,"rcx"), field(0x3c1006c,"rdi"), field(0x3c10c62,"rbp")]
pair = field(0x3c10cca,"rbp")
assert ins[0x3c10cca].operands[-1].size == 16
seen += [pair, pair+8, imm(0x3ee6a4b), show(0x3ee6a54).operands[-1].mem.disp]
for a in (0x3ee69e4, 0x3ee69e8, 0x3ee69eb, 0x3ee6a4f, 0x3ee6a5a, 0x3ee6a5e,
          0x3ee6a64, 0x3ee6a6a, 0x3c10c6e, 0x3c10ca0, 0x3c10ca7, 0x3c10cb1):
    show(a)
print("writer", list(map(hex,expected)), "receiver", list(map(hex,seen)))
assert seen == expected
for label, altered in (("meta alone", [x-meta for x in expected[:5]]),
                       ("shift +8", [x+8 for x in expected[:8]] + expected[8:]),
                       ("swap sets", expected[:3]+expected[3:5][::-1]+expected[5:]),
                       ("stride -8", expected[:8]+[expected[8]-8,expected[9]]),
                       ("key +8", expected[:-1]+[expected[-1]+8])):
    assert altered != seen[:len(altered)]
    print("rejected", label)
assert sorted(k for k,v in rel.items() if v == target) == [0x64e5b60]
for a in (0x241abca, 0x593c633, 0x593d2c3):
    assert rel[rip(show(a))] == target
print("shared lookup control")
for a in (0x3c0e799, 0x3c0e7a0, 0x3c0e7af, 0x3c0e7b7, 0x3c0e7d3, 0x3c0e7e8, 0x3c0e7f2):
    show(a)

# Re-decode single-bit displacement changes in isolated instruction copies.
for a, expected_disp in ((0x3c1006c, expected[4]), (0x3c10cca, expected[6]),
                         (0x3ee6a54, expected[9])):
    original = ins[a]
    buf = bytearray(original.bytes)
    buf[original.disp_offset] ^= 8
    changed, = md.disasm(bytes(buf), a)
    assert original.disp == expected_disp and changed.disp != expected_disp
    print("rejected displacement", hex(a), hex(original.disp), "->", hex(changed.disp))

with Path("research/work-items/RE-001-node115-function-owners/type-owners.tsv").open() as rows:
    owner = next(line.strip() for line in rows if line.startswith("SpotClearinghouse\t"))
assert owner.split("\t")[1:3] == ["component:risk", "file"]
print("published type decision", owner)
