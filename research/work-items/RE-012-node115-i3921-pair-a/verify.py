# SPDX-License-Identifier: MIT
"""#3921, reader only. From repo root, with no writes outside work/i3921-pair-a."""
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

sys.path.insert(0, "tools")
from byte_progress import compare, digest
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("requires assertions")
P = Path("research/work-items/RE-012-node115-i3921-pair-a")
OLD = P.parent / "RE-012-node115-m-info-api-a"
W = Path("work/i3921-pair-a")
W.mkdir(parents=True, exist_ok=True)
os.environ.update(TMPDIR=str(W.resolve()), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, CALLER = 0x2b7c650, 0x2b7c756, 0x2a4f580
GET, FOLD, DROP = 0x4716a30, 0x294a930, 0x23124e0
MALLOC, FAIL, RESUME = 0x64df480, 0x64df498, 0x63f0a50
SLOTS = {MALLOC: 0x6355830, FAIL: 0x141e264}
ERROR = "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"
RUST = ["rustc", "+1.95.0", "--edition=2015", "-O", "-Ccodegen-units=1"]
print(P.name, "Linux x86-64 #115", SHA, flush=True)


def run(*cmd):
    print("+", *cmd, flush=True)
    subprocess.run(cmd, check=True)


def build(src, name):
    out = W / (name + ".o")
    run(*RUST, "--crate-type=lib", "--emit=obj", src, "-o", out)
    obj = out.read_bytes()
    secs = sections(obj)
    data = {r["name"]: obj[r["offset"]:r["offset"] + r["size"]] for r in secs}
    syms = []
    for off, info, _, idx, start, size in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        symbol = data[".strtab"][off:].split(b"\0")[0].decode()
        syms.append(secs[idx]["name"] if info & 15 == 3 else symbol)
        if symbol == "reader":
            assert info & 15 == 2 and secs[idx]["name"] == ".text.reader"
            assert start == 0 and size == len(data[".text.reader"])
    assert syms.count("reader") == 1
    for sec in [".text.reader", ".eh_frame"]:
        key = ".rela" + sec
        data[key] = [(o, info & 0xffffffff, syms[info >> 32], a)
                     for o, info, a in struct.iter_unpack("<QQq", data[key])]
    return obj, data


def bind(raw, relas):
    roles = {"get": GET, "fold": FOLD, "cleanup": DROP, "_rjem_malloc": MALLOC,
             ERROR: FAIL, "_Unwind_Resume": RESUME}
    rows = []
    for off, kind, sym, a in relas:
        role, = [k for k in roles if sym == k or sym.startswith(
            f".text._ZN6reader5seams{len(k)}{k}17h")]
        dest = roles[role]
        assert kind == (9 if dest in SLOTS else 4) and a == -4
        assert raw[off:off+4] == bytes(4)
        rows.append(dict(offset=off, kind=kind, symbol=sym, addend=a, dest=hex(dest)))
    assert len(rows) == 7
    return rows


def place(raw, rows, va):
    result = bytearray(raw)
    for r in rows:
        o = r["offset"]
        struct.pack_into("<i", result, o, int(r["dest"], 16) + r["addend"] - (va + o))
    return bytes(result)


run("rustc", "+1.95.0", "-vV")
print("Python", sys.version.split()[0], "Capstone", cs.__version__)
with open("artifacts/node/115/hl-node", "rb") as f:
    node = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert digest(node) == SHA
secs = {s["name"]: s for s in sections(node)}
assert secs[".text"]["flags"] & 4


def read(sec, addr=None, size=None):
    s = secs[sec]
    pos = addr - s["address"] if addr is not None else 0
    n = s["size"] if size is None else size
    assert 0 <= pos <= pos + n <= s["size"]
    start = s["offset"] + pos
    return node[start:start+n]


def integer(b, off):
    return struct.unpack_from("<i", b, off)[0]


# Examine only the selected frames and equal-length alternatives. Validate the
# actual FDE pc_begin and range separately from the sorted unwind header.
hdr = read(".eh_frame_hdr")
base = secs[".eh_frame_hdr"]["address"]
assert hdr[:4] == bytes.fromhex("011b033b") and len(hdr) == 12 + 8 * integer(hdr, 8)
assert base + 4 + integer(hdr, 4) == secs[".eh_frame"]["address"]
frames, peers = {}, []
for x, y in struct.iter_unpack("<ii", hdr[12:]):
    start, fde = base + x, base + y
    prefix = read(".eh_frame", fde, 16)
    size = integer(prefix, 12)
    if start not in (VA, CALLER, GET, FOLD, DROP, *SLOTS.values()) and size != END - VA:
        continue
    assert fde + 8 + integer(prefix, 8) == start
    cie = fde + 4 - integer(prefix, 4)
    c = read(".eh_frame", cie, 4 + integer(read(".eh_frame", cie, 4), 0))
    encoding = parse_cie(c, 0, 8, len(c), cie, 0)
    assert encoding["fde_encoding"] == 0x1b
    if start == VA:
        assert encoding["lsda_encoding"] == 0x1b
    if size == END - VA:
        peers.append(start)
    if start in (VA, CALLER, GET, FOLD, DROP, *SLOTS.values()):
        assert start not in frames
        frames[start] = dict(start=start, end=start+size, fde=fde, cie=cie)

target = read(".text", VA, END - VA)
assert frames[VA]["end"] == END and frames[CALLER]["end"] == 0x2a4fc4b
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(b, addr):
    ins = list(md.disasm(b, addr))
    assert sum(i.size for i in ins) == len(b)
    return ins


refs = {hex(i.address): i.bytes.hex() for i in decode(read(".text", CALLER, 0x2a4fc4b-CALLER), CALLER)
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == VA}
assert list(refs) == ["0x2a4f6d1", "0x2a4f80c"]
dyn = [(slot, info, add) for slot, info, add in struct.iter_unpack("<QQq", read(".rela.dyn"))
       if slot in SLOTS]
assert sorted(dyn) == [(s, 8, v) for s, v in SLOTS.items()]
plt = read(".plt", RESUME, 6)
slot = RESUME + 6 + integer(plt, 2)
assert plt[:2] == b"\xff\x25" and slot == 0x64ee178
(info, add), = [(k, a) for s, k, a in struct.iter_unpack("<QQq", read(".rela.plt")) if s == slot]
name = integer(read(".dynsym"), 24 * (info >> 32))
assert info & 0xffffffff == 7 and add == 0
assert read(".dynstr")[name:].split(b"\0")[0] == b"_Unwind_Resume"

# Read just the referenced shards one at a time. Validate existing helper
# bytes, including the four published placements of the projection.
registry = json.loads(Path("research/byte-windows.json").read_bytes())
assert registry["targets"]["node115"]["sha256"] == SHA
replacement = P.parent / "RE-001-node115-i3929-pair-a/candidate.json"
assert sum(registry["shards"].count(str(path)) for path in (OLD / "candidate.json", replacement)) == 1
prior, = json.loads((OLD / "candidate.json").read_bytes())["windows"]
assert prior["start"] == VA and prior["end"] == END and prior["comparison_mode"] == "extent-mismatch"
assert prior["target_body_sha256"] == digest(target)
helpers = {}
for addr, shard in [(GET, "dep-vendored-crates-05"), (FOLD, "fp-info-api"),
                    (DROP, "dep-rust-core-02"), (SLOTS[MALLOC], "dep-native-libraries-02"),
                    (SLOTS[FAIL], "dep-rust-alloc-01")]:
    path = f"research/byte-windows/{shard}.json"
    assert path in registry["shards"]
    rec, = [r for r in json.loads(Path(path).read_bytes())["windows"] if r["start"] == addr]
    n = frames[addr]["end"] - addr
    assert rec["end"] == addr + n and rec["target"] == "node115"
    source = rec["source"]
    with open(source["path"], "rb") as f:
        f.seek(source["offset"])
        data = f.read(n)
    assert digest(data) == source["body_sha256"]
    if addr == FOLD:
        link = rec["relocations"]
        rows = json.loads(Path(link["path"]).read_bytes())
        for part in link["pointer"]:
            rows = rows[part]
        assert len(rows) == 4
        data = place(data, rows, addr)
    assert data == read(".text", addr, n) and digest(data) == rec["target_body_sha256"]
    helpers[hex(addr)] = [rec["id"], digest(data)]
print("FDEs", frames, "caller xrefs", refs, "helpers checked", len(helpers))

old = (OLD / "reader.rs").read_bytes()
assert digest(old) == "ebb4370e51c7fc8d3f2dd5ee3c05bb46fc91fa0f75f54c80b0242604ee9c713a"
before = build(OLD / "reader.rs", "before")[1][".text.reader"]
assert before == (OLD / "reader.bin").read_bytes() and len(before) == 263
assert digest(before) == prior["source"]["body_sha256"]
print("baseline mismatch", len(before), "vs", len(target))
obj, data = build(P / "reader.rs", "first")
assert obj == build(P / "reader.rs", "second")[0]
raw = data[".text.reader"]
relas = bind(raw, data[".rela.text.reader"])
stats = compare(raw, target, relas)
assert stats["raw_equal_bytes"] == 234 and stats["relocation_qualified"]
placed = place(raw, relas, VA)
assert placed == target
if str(replacement) in registry["shards"]:
    live, = json.loads(replacement.read_bytes())["windows"]
    assert live["prior_candidate"] == prior and live["id"] == prior["id"]
    assert (live["start"], live["end"], live["target_body_sha256"]) == (VA, END, digest(placed))
    assert live["source"]["path"] == str(replacement.parent / "placed.bin")
    assert Path(live["source"]["path"]).read_bytes() == placed
ins = decode(target, VA)
calls = [i for i in ins if i.mnemonic == "call"]
for i, r in zip(calls, relas, strict=True):
    assert i.address + i.size - 4 == VA + r["offset"]
    op = i.operands[0]
    if r["kind"] == 9:
        assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
        dest = i.address + i.size + op.mem.disp
    else:
        assert op.type == cs.CS_OP_IMM
        dest = op.imm
    assert dest == int(r["dest"], 16)
    print(hex(i.address), i.bytes.hex(), r["symbol"], "->", hex(dest))
hits = [a for a in peers if compare(raw, read(".text", a, len(raw)), relas)["relocation_qualified"]]
assert hits == [VA]
print("same-size FDE hits", list(map(hex, hits)), "of", len(peers))

# Object FDE is identified by its section relocation. The frame instructions
# and LSDA call-site table have no other address-dependent fields here.
(pc, _, _, _), = [r for r in data[".rela.eh_frame"] if r[2] == ".text.reader"]
assert (pc + 9, 2, ".gcc_except_table.reader", 0) in data[".rela.eh_frame"]
frame = data[".eh_frame"][pc-8:]
fde = frames[VA]["fde"]
actual = read(".eh_frame", fde, len(frame))
assert integer(frame, 0) == integer(actual, 0) == len(frame)-4 == 60
assert frame[12:17] == actual[12:17] and frame[16] == 4 and frame[21:] == actual[21:]
lsda = fde + 17 + integer(actual, 17)
table = data[".gcc_except_table.reader"]
assert lsda == 0x26a240 and table == read(".gcc_except_table", lsda, 20)
assert table[:4] == bytes.fromhex("ffff0110")
print("CFI bytes", len(frame)-21, "LSDA", hex(lsda), table.hex())

# Hold the other edits fixed, remove only the hints. Reuse the existing
# synthetic fixtures under cfg(test), never call the production externs.
source = (P / "reader.rs").read_bytes()
assert source.count(b"std::hint::cold_path();") == 2
(W / "plain.rs").write_bytes(source.replace(b"std::hint::cold_path();", b""))
plain = build(W / "plain.rs", "plain")[1][".text.reader"]
assert plain == before and len(plain) != len(target)
print("without both hints", len(plain), digest(plain))
(W / "fixtures.rs").write_bytes(source + old[old.index(b"#[cfg(test)]"):])
run(*RUST, "--test", W / "fixtures.rs", "-o", W / "fixtures")
run(W / "fixtures", "--test-threads=1")
for r in relas:
    shifted = [dict(x, dest=hex(int(x["dest"], 16)+1)) if x is r else x for x in relas]
    assert place(raw, shifted, VA) != target
for off in (0x11, 0x3a, 0x95, 0xf1):
    corrupt = bytearray(target)
    corrupt[off] ^= 1
    assert not compare(raw, corrupt, relas)["relocation_qualified"]
print("rejected 7 individual +1 destinations and 4 non-field mutations")
record = dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(raw),
              relocations=relas, raw=raw.hex(), target=target.hex(), placed=placed.hex(),
              target_body_sha256=digest(target), comparison=stats, same_size=len(peers),
              hits=hits, fde=actual.hex(), object_fde=frame.hex(), lsda=table.hex(),
              instructions=[f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in ins])
result = dict(target_sha256=SHA, object_sha256=digest(obj), rust_sha256=digest(source),
              baseline=before.hex(), without_hints=plain.hex(), frames=list(frames.values()),
              caller_sites=refs, got=dyn, plt=[plt.hex(), slot, info, add], helpers=helpers,
              records=[record])
(W / "records.json").write_text(json.dumps(result, indent=2) + "\n")
(W / "reader.bin").write_bytes(raw)
for name in ("records.json", "reader.bin"):
    assert (W / name).read_bytes() == (P / name).read_bytes(), name
print("PASS two identical objects", digest(obj), "234/262 raw, 234/234 outside RELA, 262/262 placed")
