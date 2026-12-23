"""Test the second Exchange layout for issue #3920's three 455-byte functions."""
import importlib.util
import json
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions must be enabled")

packet = Path(__file__).resolve().parent
base = Path("research/work-items/RE-010-node115-perp-notional-fold")
# Use only the existing object reader, compiler flags and comparison function.
spec = importlib.util.spec_from_file_location("fold", base / "verify.py")
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
path = Path(fold.TARGET)
with path.open("rb") as stream:
    h = sha256()
    for block in iter(lambda: stream.read(1 << 20), b""):
        h.update(block)
assert h.hexdigest() == fold.TARGET_SHA
node = ELFFile(path.open("rb"))
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
print(packet.name, "#115", h.hexdigest())
out = Path(sys.argv[1]).resolve()
out.mkdir()
save = sys.argv[2:] == ["--save"]
assert save or len(sys.argv) == 2


def read(address, length):
    node.stream.seek(next(node.address_offsets(address, length)))
    data = node.stream.read(length)
    assert len(data) == length
    return data


def signed(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


def compile_at(name, prefix):
    directory = out / name
    directory.mkdir()
    # Project the field at a new offset in the original MIT comparison.
    src = (base / "probe.rs").read_text()
    assert src.count("prefix: [u8; 0x7c0]") == 1
    err = '../RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs'
    (directory / "err.rs").write_bytes((base / err).read_bytes())
    src = src.replace(err, 'err.rs').replace("prefix: [u8; 0x7c0]", f"prefix: [u8; {prefix:#x}]")
    (directory / "probe.rs").write_text(src)
    subprocess.run(fold.FLAGS + ["--target=x86_64-unknown-linux-gnu", "probe.rs"],
                   cwd=directory, check=True)
    subprocess.run(["ar", "x", "libp.rlib"], cwd=directory, check=True)
    (function,) = [(code, rows) for obj in directory.glob("*.rcgu.o")
                   for symbol, code, rows in fold.functions(obj) if "try_fold" in symbol and len(code) == 455]
    return function


old, a = compile_at("small", 0x7c0)
body, b = compile_at("large", 0x1330)
assert compile_at("repeat", 0x1330) == (body, b)
assert old == (base / "bodies.bin").read_bytes()
assert [i for i in range(455) if body[i] != old[i]] == [83, 84]
assert signed(body, 83) == 0x1340 and signed(old, 83) == 0x7d0
assert len(b) == 13 and not any(r["offset"] <= 86 and r["offset"] + 4 > 83 for r in b)
starts = (0x294c250, 0x543f7c0, 0x54413e0)
callers = (0x234f1b0, 0x5ba3380, 0x5b8b260)
destinations = [0x44e0810, 0x5b03a10, 0x50eaf10, 0x5630000, 0x5630000,
                0x7d3212, 0x648c5f8, 0x648b990, 0x64df6a0, 0x63f0a50,
                0x44e0810, 0x63f0a50, 0x64df4c0]
wanted = set(starts + callers) | {0x44e0810, 0x5b03a10, 0x5b03ae0, 0x50eaf10, 0x5630000}
frames = {}
with open("work/index/node-115-fde.tsv") as tsv:
    next(tsv)
    for line in tsv:
        start, end, _, sec, fde, *_ = line.split()
        va = int(start, 16)
        if va not in wanted:
            continue
        frame = int(fde, 16)
        data = read(frame, 16)
        assert sec == ".text" and frame + 8 + signed(data, 8) == va
        assert signed(data, 12) == int(end, 16) - va
        frames[va] = signed(data, 12)
assert set(frames) == wanted
records = []
for j, (start, caller) in enumerate(zip(starts, callers)):
    required = body if j == 2 else old
    refs = b if j == 2 else a
    target = read(start, frames[start])
    stats = fold.compare(required, target, refs)
    assert stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 403
    cross = fold.compare(old if j == 2 else body, target, refs)
    assert cross["non_relocation_difference_offsets"] == [83, 84]
    calls = [hex(i.address) for i in cs.disasm(read(caller, frames[caller]), caller)
             if i.bytes[0] == 0xe8 and i.operands[0].imm == start]
    assert len(calls) == 2
    print(hex(start), "raw", stats["raw_equal_bytes"], "fixed 403/403; other layout fails +83 and +84", calls)
    records.append(dict(start=start, end=start+455, caller=caller, calls=calls,
                        target_hex=target.hex(), metrics=stats, wrong_layout=cross))

start = starts[-1]
fields = []
for row, dest in zip(b, destinations, strict=True):
    where = row["offset"]
    assert start + where + 4 + signed(target, where) == dest
    item = {k: v for k, v in row.items() if k != "const"}
    item["destination"] = dest
    if row["const"] is not None:
        assert read(dest, len(row["const"])) == row["const"]
    if dest in frames:
        item["callee_bytes"] = frames[dest]
    fields.append(item)
records[-1]["relocations"] = fields
# Verify that the distinct 198-byte lookup helpers use the same layout delta.
assert read(0x5b03a30, 7).hex() == "4c3bb640460000"
assert read(0x5b03b00, 7).hex() == "4c3bb6d03a0000"
assert signed(read(0x5b03a30, 7), 3) - signed(read(0x5b03b00, 7), 3) == 0x1340 - 0x7d0
bound = {0x648b990: 0x434c18, 0x648c5f8: 0x44e0810, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab}
assert {x: y for x, kind, y in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
        if x in bound and kind == 8} == bound
assert read(0x434c18, 37) == b"l1/src/dex_registry/clearinghouses.rs"
assert struct.unpack("<QII", read(0x648b998, 16)) == (37, 11, 29)
for k in range(455):
    mutant = bytearray(target)
    mutant[k] ^= 1
    assert (not fold.compare(body, mutant, fields)["relocation_qualified"] or
            any(start + r["offset"] + 4 + signed(mutant, r["offset"]) != r["destination"] for r in fields))
print("455/455 mutations rejected with fixed destinations; 0xb70 layout shift agrees in both checks")


def check(name, value):
    data = value if isinstance(value, bytes) else (json.dumps(value, indent=2) + "\n").encode()
    if save:
        (packet / name).write_bytes(data)
    assert (packet / name).read_bytes() == data


check("fold.bin", body)
check("comparison.json", dict(sha256=h.hexdigest(), source_sha256=sha256(body).hexdigest(),
                              baseline_sha256=sha256(old).hexdigest(), bindings=bound, records=records))
location = "research/work-items/" + packet.name + "/"
evidence = location + "comparison.json"
candidate = dict(id="node115-i3920-large-perp-fold-54413e0", component="exchange",
                 dependency="rust-core", target="node115", start=start, end=start+455,
                 label="Map::try_fold for perp order notional with Exchange+0x1340 length (0x54413e0)",
                 target_body_sha256=sha256(target).hexdigest(),
                 source_kind="Rust 1.95.0 core with independent closure projection",
                 boundary_basis="Complete #115 FDE and Rust Map::try_fold STT_FUNC",
                 source=dict(path=location+"fold.bin", encoding="binary", offset=0, length=455,
                             body_sha256=sha256(body).hexdigest()), evidence=evidence,
                 relocations=dict(path=evidence, pointer=["records", 2, "relocations"]))
check("candidate.json", dict(schema_version=1, windows=[candidate]))
