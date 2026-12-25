"""Rebuild the MessagePack signed integer writer from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
from build import build
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-signed-writer.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
emit = bool(sys.argv[1:])
elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-rmp-signed-writer-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body) == branches(dst), key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"MessagePack signed integer writer ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


s = 0x4e38270
check(ends[s]-s == 1115, "FDE")
edges = [0x5b2c010, 0x57cde80, 0x57d03d0, 0x57d0470, 0x57d06b0, 0x57d0a80] + [0x5963a10]*8
offsets = [385, 429, 475, 522, 582, 608, 697, 751, 808, 866, 923, 981, 1038, 1096]
roles = ["extend_from_slice", "write_marker", "write_u8", "write_u16", "write_u32", "write_u64",
         "do_reserve_and_handle"]
labels = {w["start"]: w["label"] for w in windows}
with tempfile.TemporaryDirectory() as tmp:
    pattern = "write_sint|" + "|".join(roles)
    funcs = {n: pair for path in build(tmp) for n, pair in extract(path, pattern).items()}
name, = [n for n, (b, _) in funcs.items() if "sint10write_sint" in n and len(b) == 1115]
body, rel = funcs[name]
check([r["offset"] for r in rel] == offsets and all(r["kind"] == 4 for r in rel), "PLT32")
check(len({r["symbol"] for r in rel[6:]}) == 1, "reserve")
ops = {i.address-s: i for i in decoder.disasm(data(s), s)}
for f, dest in zip(rel, edges, strict=True):
    i = ops[f["offset"]-1]
    check(i.mnemonic == "call" and i.operands[0].imm == dest, dest)
helpers = []
for pos, role in enumerate(roles):
    symbol = rel[pos]["symbol"].removeprefix(".text.")
    check(role in symbol, symbol)
    dest = edges[pos]
    nested, masks = funcs[symbol]
    target = data(dest)
    matched = len(nested) == len(target) and compare(nested, target, masks)["relocation_qualified"]
    check(matched if pos < 2 else role in labels[dest], role)
    helpers.append(dict(role=role, address=dest, compiled=len(nested), target=len(target), matched=matched))
    print(role, hex(dest), len(nested), len(target), matched)

for pos, marker in [(94, 0xd0), (171, 0xd1), (264, 0xd2), (348, 0xd3)]:
    check(ops[pos].mnemonic == "mov" and ops[pos].operands[1].imm == marker, pos)
for pos, width in [(411, 128), (460, 256), (507, 65536)]:
    check(ops[pos].mnemonic == "cmp" and ops[pos].operands[1].imm == width, pos)
sites = []
for caller, site in [(0x4d7f960, 0x4d7fafb), (0x5102600, 0x5102630), (0x51a3200, 0x51a33cc)]:
    instr = {i.address: i for i in decoder.disasm(data(caller), caller)}[site]
    check(caller in labels and instr.mnemonic == "call" and instr.operands[0].imm == s, site)
    sites.append(dict(caller=caller, site=site))
    print("caller", hex(caller), hex(site), hex(s))
register(s, name, "write_sint", edges, dict(sites=sites, helpers=helpers))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
for file in (archive, evidence):
    db["evidence_sha256"][str(file)] = sha(files[file])
if str(shard) not in db["shards"]:
    db["shards"].append(str(shard))
files[index] = encode(db)
for file, data in files.items():
    if emit:
        file.write_bytes(data)
    else:
        check(unchanged(file, data), file)
