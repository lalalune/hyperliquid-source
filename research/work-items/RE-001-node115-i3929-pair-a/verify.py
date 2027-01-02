# SPDX-License-Identifier: MIT
"""Offline replay from the repository root. Only the synthetic Rust tests run."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
from struct import iter_unpack, pack_into, unpack_from
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
import unwind_registry as unwind

if not __debug__ or sys.argv[1:] not in ([], ["--record"]):
    raise SystemExit("run python3 -B verify.py [--record] without -O")

here = Path(__file__).resolve().parent
prior = Path("research/work-items/RE-012-node115-m-info-api-a")
work = Path("work/i3929-pair-a").resolve()
work.mkdir(parents=True, exist_ok=True)
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
va, end = 0x2b7c650, 0x2b7c756
size = end - va
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def string(table, off):
    return table[off:table.index(b"\0", off)].decode()


def sections(data):
    """ELF64 little endian x86-64, indexed in section header order."""
    if not (data[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", data, 18)[0] == 62):
        raise AssertionError()
    offset, = unpack_from("<Q", data, 40)
    stride, count, names = unpack_from("<HHH", data, 58)
    if not (stride == 64 and names < count):
        raise AssertionError()
    rows = [unpack_from("<I12xQQQ", data, offset + i * stride) for i in range(count)]
    _, _, pos, n = rows[names]
    table = data[pos:pos+n]
    return {string(table, k): (addr, off, length) for k, addr, off, length in rows}


def decode(data, pc):
    seq = list(md.disasm(data, pc))
    if not (sum(i.size for i in seq) == len(data)):
        raise AssertionError()
    return seq


with node.open("rb") as stream:
    elf = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
if not (sha(elf) == digest):
    raise AssertionError()
print(here.name, "node115", digest)
sec = sections(elf)


def read(section, addr=None, n=None):
    base, pos, length = sec[section]
    offset = 0 if addr is None else addr - base
    count = length if n is None else n
    if not (0 <= offset <= offset + count <= length):
        raise AssertionError()
    return elf[pos+offset:pos+offset+count]


hdr = sec[".eh_frame_hdr"][0]
if not (read(".eh_frame_hdr", hdr, 4) == bytes.fromhex("011b033b")):
    raise AssertionError()


def frame(index, start, stop):
    a, b = unpack_from("<ii", read(".eh_frame_hdr", hdr + 12 + 8*index, 8))
    f = hdr + b
    n, delta, pc, span = unpack_from("<IIiI", read(".eh_frame", f, 16))
    if not (hdr + a == f + 8 + pc == start and start + span == stop):
        raise AssertionError()
    return f, f + 4 - delta, read(".eh_frame", f, n+4)


fde, cie, tf = frame(37168, va, end)
lsda = fde + 17 + unpack_from("<i", tf, 17)[0]
if not ((fde, cie, lsda, tf[16]) == (0x1186110, 0x103d604, 0x26a240, 4)):
    raise AssertionError()
tc, tl = read(".eh_frame", cie, 32), read(".gcc_except_table", lsda, 20)
if not (cie + 19 + unpack_from("<i", tc, 19)[0] == 0x64efa28):
    raise AssertionError()
if not (tl == bytes.fromhex("ffff0110 00c4010000 c4010df10100 d101350000")):
    raise AssertionError()
frame(37169, 0x2b7c760, 0x2b7ca26)
if not (read(".text", end, 10) == b"\xcc"*10):
    raise AssertionError()
target = read(".text", va, size)
caller = 0x2a4f580
frame(35272, caller, 0x2a4fc4b)
refs = {hex(i.address): i.bytes.hex() for i in decode(read(".text", caller, 1739), caller)
        if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
        and i.operands[0].imm == va}
if not (list(refs) == ["0x2a4f6d1", "0x2a4f80c"]):
    raise AssertionError()
print("reader", hex(va), hex(end), "FDE", hex(fde), "caller sites", *refs)
slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0}
if not (sorted((p, info, s) for p, info, s in iter_unpack("<QQq", read(".rela.dyn"))
              if p in slots) == [(p, 8, s) for p, s in slots.items()]):
    raise AssertionError()
plt = read(".plt", 0x63f0a50, 6)
if not (plt[:2] == b"\xff\x25" and 0x63f0a56 + unpack_from("<i", plt, 2)[0] == 0x64ee178):
    raise AssertionError()
(info, add), = [(i, a) for p, i, a in iter_unpack("<QQq", read(".rela.plt")) if p == 0x64ee178]
name, = unpack_from("<I", read(".dynsym"), 24 * (info >> 32))
if not ((info & 0xffffffff, add, string(read(".dynstr"), name)) == (7, 0, "_Unwind_Resume")):
    raise AssertionError()


def placed(raw, start, fields):
    out = bytearray(raw)
    for r in fields:
        p = r["offset"]
        if not (r["addend"] == -4 and r["kind"] in (4, 9) and out[p:p+4] == bytes(4)):
            raise AssertionError()
        pack_into("<i", out, p, int(r["dest"], 16) - 4 - start - p)
    return bytes(out)


# Resolve just the prior reader and its helper records. Release each shard in turn.
registry = json.loads(Path("research/byte-windows.json").read_bytes())
if not (registry["targets"]["node115"]["sha256"] == digest):
    raise AssertionError()
shards = registry["shards"]
packet = here.relative_to(Path.cwd())
archive = prior/"candidate.json"
candidate = packet/"candidate.json"
# The 263-byte mismatch remains immutable, including after this shard replaces it.
if not (sha(archive.read_bytes()) == "d84bef301b5ad430e33ac602f38756b4a69e6d92a36c9687eba1e620f4c55e12"):
    raise AssertionError()
if not (shards.count(str(archive)) + shards.count(str(candidate)) == 1):
    raise AssertionError()


def window(path, start):
    if not (path == archive or str(path) in shards):
        raise AssertionError()
    row, = [r for r in json.loads(path.read_bytes())["windows"] if r["start"] == start]
    if not (row["target"] == "node115"):
        raise AssertionError()
    s = row["source"]
    with open(s["path"], "rb") as file:
        file.seek(s["offset"])
        raw = file.read(s.get("length", row["end"]-start))
    if not (sha(raw) == s["body_sha256"]):
        raise AssertionError()
    if not (sha(read(".text", start, row["end"]-start)) == row["target_body_sha256"]):
        raise AssertionError()
    return row, raw


old, before = window(archive, va)
if not ((old["id"], old["comparison_mode"], old["end"], len(before)) == (
    "node115-info-extra-agents-reader-2b7c650", "extent-mismatch", end, 263)):
    raise AssertionError()
helpers = {}
for start, index, shard in [
    (0x4716a30, 88329, "dep-vendored-crates-05"), (0x294a930, 33511, "fp-info-api"),
    (0x23124e0, 17947, "dep-rust-core-02"), (0x6355830, 134158, "dep-native-libraries-02"),
    (0x141e264, 64, "dep-rust-alloc-01"), (0x5cad7b0, 122029, "dep-rust-std")
]:
    row, data = window(Path("research/byte-windows")/(shard+".json"), start)
    frame(index, start, row["end"])
    if start == 0x294a930:
        fold = json.loads(Path(row["evidence"]).read_bytes())["records"][0]
        if not (fold["start"] == start and len(fold["relocations"]) == 4):
            raise AssertionError()
        data = placed(data, start, fold["relocations"])
    if not (data == read(".text", start, row["end"]-start)):
        raise AssertionError()
    helpers[hex(start)] = [row["id"], len(data), sha(data)]
print("six archived helper bodies verified, including placed fold. PLT JUMP_SLOT _Unwind_Resume")

# Bind by compiler symbol, not by copying the captured operand.
bindings = {"get": 0x4716a30, "fail": 0x64df498, "malloc": 0x64df480,
            "fold": 0x294a930, "cleanup": 0x23124e0, "_Unwind_Resume": 0x63f0a50}


def inspect(obj):
    table = sections(obj)
    names = list(table)

    def section(key):
        _, off, n = table[key]
        return obj[off:off+n]

    raw = section(".text.reader")
    strings = section(".strtab")
    symbols = []
    funcs = []
    for p, typ, _, ndx, value, n in iter_unpack("<IBBHQQ", section(".symtab")):
        sym = names[ndx] if typ & 15 == 3 else string(strings, p)
        symbols.append(sym)
        if sym == "reader":
            funcs.append((typ, names[ndx], value, n))
    if not (funcs == [(18, ".text.reader", 0, len(raw))]):
        raise AssertionError()

    def rela(key):
        return [(p, info & 0xffffffff, symbols[info >> 32], a)
                for p, info, a in iter_unpack("<QQq", section(".rela"+key))]

    fields = []
    for p, kind, sym, add in rela(".text.reader"):
        m = re.fullmatch(r"\.text\._ZN6reader5seams\d(get|fold|cleanup)17h[0-9a-f]{16}E", sym)
        role = m[1] if m else sym
        if not (kind == (9 if role in ("fail", "malloc") else 4)):
            raise AssertionError()
        if not (raw[p-2:p] == b"\xff\x15" if kind == 9 else raw[p-1] == 0xe8):
            raise AssertionError()
        fields.append(dict(offset=p, kind=kind, symbol=sym, addend=add,
                           role=role, dest=hex(bindings[role]), width=4))
    if not (len(fields) == 7):
        raise AssertionError()
    eh = section(".eh_frame")
    if not (rela(".eh_frame")[-3:] == [(0x7b, 2, "DW.ref.rust_eh_personality", 0),
                                      (0x90, 2, ".text.reader", 0),
                                      (0x99, 2, ".gcc_except_table.reader", 0)]):
        raise AssertionError()
    if not (rela(".data.DW.ref.rust_eh_personality") == [(0, 1, "rust_eh_personality", 0)]):
        raise AssertionError()
    return raw, fields, eh[0x68:0x88], eh[0x88:], section(".gcc_except_table.reader")


base = (prior/"reader.rs").read_bytes()
if not (sha(base) == "ebb4370e51c7fc8d3f2dd5ee3c05bb46fc91fa0f75f54c80b0242604ee9c713a"):
    raise AssertionError()
source = (base[:base.index(b"/// Requires")] + (here/"reader.rs").read_bytes() +
          b"\n" + base[base.index(b"#[cfg(test)]"):])
rust = ["rustc", "+1.95.0", "--edition=2015", "-O", "-Ccodegen-units=1", "reader.rs"]
with tempfile.TemporaryDirectory(dir=work) as tmp:
    path = Path(tmp)
    env = dict(os.environ, TMPDIR=tmp, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")

    def run(args):
        print("+", " ".join(args), flush=True)
        return subprocess.check_output(args, cwd=tmp, env=env, text=True)

    def build(src, name, *flags):
        (path/"reader.rs").write_bytes(src)
        run(rust + ["--crate-type=lib", "--emit=obj", "-o", name, *flags])
        return (path/name).read_bytes()

    if not (inspect(build(base, "prior.o"))[0] == before):
        raise AssertionError()
    print("replayed prior", len(before), "vs", size, "extent mismatch", sha(before))
    obj = build(source, "first.o")
    if not (build(source, "second.o") == obj):
        raise AssertionError()
    raw, rel, sc, sf, sl = inspect(obj)
    print("two identical objects", sha(obj))
    alt, alt_rel, *_ = inspect(build(source, "control.o", "--cfg", "no_miss_hint"))
    run(rust + ["--test", "-o", "fixtures"])
    tests = run(["./fixtures", "--test-threads=1"])
    if not ("6 passed; 0 failed" in tests):
        raise AssertionError()
    print("\n".join(line for line in tests.splitlines() if line.startswith("test ") and " ... " in line))

if not (len(raw) == len(alt) == size):
    raise AssertionError()
calls = [i for i in decode(target, va) if i.mnemonic == "call"]
if not ([i.address + i.size - va - 4 for i in calls] == [r["offset"] for r in rel]):
    raise AssertionError()
for ins, r in zip(calls, rel):
    op = ins.operands[0]
    if r["kind"] == 9:
        if not (op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP):
            raise AssertionError()
        dst = ins.address + ins.size + op.mem.disp
    else:
        if not (op.type == capstone.CS_OP_IMM):
            raise AssertionError()
        dst = op.imm
    if not (hex(dst) == r["dest"]):
        raise AssertionError()
    print(hex(ins.address), r["role"], "->", hex(dst))

linked = placed(raw, va, rel)
diff = [i for i in range(size) if raw[i] != target[i]]
if not (diff == [r["offset"] + j for r in rel for j in range(4)] and linked == target):
    raise AssertionError()
print("raw", size-len(diff), "/", size, "placed", size, "/", size, "no masks")


def place_frames(c, f):
    # PC32 personality slot, CIE back-reference, PC32 function and LSDA.
    c, f = bytearray(c), bytearray(f)
    if not (unpack_from("<I", f, 4)[0] == 0x24):
        raise AssertionError()
    for buf, offset, value in [(c, 19, 0x64efa28-cie-19), (f, 8, va-fde-8),
                               (f, 17, lsda-fde-17)]:
        if not (buf[offset:offset+4] == bytes(4)):
            raise AssertionError()
        pack_into("<i", buf, offset, value)
    pack_into("<I", f, 4, fde+4-cie)
    return bytes(c), bytes(f)


if not (place_frames(sc, sf) == (tc, tf) and sl == tl):
    raise AssertionError()
print("placed CIE 32/32, placed FDE 64/64, raw LSDA 20/20")
alternate = placed(alt, va, alt_rel)
controls = {"omit_miss_hint_placed_differences": sum(a != b for a, b in zip(alternate, target))}
if not (controls["omit_miss_hint_placed_differences"] > 0):
    raise AssertionError()
for i, r in enumerate(rel):
    wrong = rel.copy()
    wrong[i] = dict(r, dest=hex(int(r["dest"], 16)+1))
    if not (placed(raw, va, wrong) != target):
        raise AssertionError()
controls["rejected_shifted_destinations"] = len(rel)
for offset in [0x20, 0x3a, 0x95]:
    bad = bytearray(raw)
    bad[offset] ^= 1
    if not (placed(bad, va, rel) != target):
        raise AssertionError()
controls["rejected_bit_flips"] = ["0x20", "0x3a", "0x95"]
bad = bytearray(sf)
if not (bad[0x23] == 96):
    raise AssertionError()
bad[0x23] ^= 1
if not (place_frames(sc, bad) != (tc, tf)):
    raise AssertionError()
bad = bytearray(sl)
bad[12] ^= 1
if not (bad != tl):
    raise AssertionError()
controls["rejected_unwind_changes"] = ["CFA offset", "landing pad"]
print("controls", controls)

record = dict(target_sha256=digest, id=old["id"], component="info-api", start=va, end=end,
              target_body_sha256=sha(target), target=target.hex(), caller_xrefs=refs,
              previous=dict(source_sha256=sha(base), length=len(before), body=before.hex(),
                            body_sha256=sha(before), comparison_mode="extent-mismatch"),
              source_sha256=sha(source), object_sha256=sha(obj), source_body_sha256=sha(raw),
              raw=raw.hex(), relocations=rel, placed=linked.hex(), slots={hex(p): hex(a) for p,a in slots.items()},
              unwind_resume_plt=plt.hex(), helpers=helpers, raw_differences=diff,
              metrics=dict(windows=1, length=size, raw_equal_bytes=size-len(diff),
                           placed_equal_bytes=size, raw_equal_windows=0, placed_equal_windows=1),
              unwind={k: dict(va=hex(a), source=x.hex(), target=y.hex())
                      for k,a,x,y in [("cie",cie,sc,tc), ("fde",fde,sf,tf), ("lsda",lsda,sl,tl)]},
              no_miss_hint=dict(raw=alt.hex(), relocations=alt_rel, placed=alternate.hex()),
              controls=controls)
# Use the object reader for the registry's canonical frame identity in addition
# to comparing every byte at the measured placements above.
compiled = unwind.uc.Object(obj)
(_, section_id, offset, extent), = [r for r in compiled.functions() if "reader" in r[0]]
if not ((offset, extent) == (0, size)):
    raise AssertionError()
frame_info = compiled.frame(section_id, offset)
fde_size, lsda_size = unwind.frame_sizes(frame_info)
proof = dict(result="equal", record=unwind.frame_digest(frame_info), symbol="reader",
             fde_bytes=fde_size, lsda_bytes=lsda_size, evidence=str(packet/"records.json"))
if not (unwind.validate_unwind_record(proof, va, unwind.uc.load_target())):
    raise AssertionError()
print("unwind registry", proof["record"], fde_size, lsda_size)
entry = {k: old[k] for k in ("id", "component", "target", "label", "start", "end",
                              "target_body_sha256", "source_kind", "boundary_basis")}
entry.update(source=dict(path=str(packet/"placed.bin"), encoding="binary", offset=0,
                         length=len(linked), body_sha256=sha(linked)),
             evidence=str(packet/"records.json"), relocations=None, unwind=proof,
             prior_candidate=old)
shard = dict(schema_version=1, windows=[entry])
for name, data in [("records.json", (json.dumps(record, indent=2)+"\n").encode()), ("reader.bin", raw),
                   ("placed.bin", linked), ("candidate.json", (json.dumps(shard, indent=2)+"\n").encode())]:
    if sys.argv[1:]:
        (here/name).write_bytes(data)
    if not ((here/name).read_bytes() == data):
        raise AssertionError(name)
    print(sha(data), name)

if str(candidate) in shards:
    for name in ("placed.bin", "records.json"):
        if not (registry["evidence_sha256"][str(packet/name)] == sha((here/name).read_bytes())):
            raise AssertionError()
    print("active reader registration verified")
else:
    print("prior mismatch is registered, verified replacement available")
