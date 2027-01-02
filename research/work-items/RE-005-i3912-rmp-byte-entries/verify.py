"""Replay generic MessagePack byte entries and audit candidate copies."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone

from build import build

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-byte-entries.json")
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
rela = sec[".rela.dyn"]
relative = {slot: add for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
def contents(image, section):
    start, size = section["offset"], section["size"]
    if start < 0 or size < 0 or start + size > len(image):
        raise ValueError('section extent out of image: offset=%r size=%r image=%d' % (start, size, len(image)))
    return image[start:start + size]

def collect(objects):
    funcs, literals, tables = {}, {}, {}
    for path in objects:
        image = path.read_bytes()
        funcs.update(extract(path, "serialize_newtype_variant|serialize_entry|write_map_len|3end17h"))
        for section in sections(image):
            name = section["name"]
            if name.startswith(".rodata."):
                literals[name] = contents(image, section)
            if name.startswith(".gcc_except_table."):
                tables[name.removeprefix(".gcc_except_table.")] = contents(image, section)
        # Promoted constants are STT_OBJECT rather than section references.
        off, = struct.unpack_from("<Q", image, 40)
        count, = struct.unpack_from("<H", image, 60)
        headers = [struct.unpack_from("<IIQQQQIIQQ", image, off+64*i) for i in range(count)]
        sym = next(h for h in headers if h[1] == 2)
        names = headers[sym[6]][4]
        for pos, info, _, j, value, n in struct.iter_unpack("<IBBHQQ", image[sym[4]:sym[4]+sym[5]]):
            if info % 16 == 1 and 0 < j < count and 0 < n <= 3:
                name = image[names+pos:image.index(0, names+pos)].decode()
                start = headers[j][4]+value
                literals[name] = image[start:start+n]
    by_key = {}
    for name, (body, rel) in funcs.items():
        if "TaggedSerializer" in name and "serialize_newtype_variant" in name and len(body) == 320:
            key = literals[rel[2]["symbol"]].decode()
            check(key not in by_key and len(key) == body[145], key)
            by_key[key] = name
    return funcs, by_key, tables


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected, attempts = [], [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-rmp-byte-entries-{s:x}"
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
                         label=f"MessagePack byte entry ({key} probe) {name}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section" +
                         (" (reused for an additional target copy of the same compiled body)" if context["reuse"] else ""),
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


audit = runpy.run_path(str(here.parent / "RE-005-node115-reuse-callee-audit/audit.py"))
image = audit["Image"](elf)
parents = {r["start"]: r for r in json.loads(
    (here.parent / "RE-010-alt-action-serializers/comparison.json").read_bytes())["records"]}
labels = {w["start"]: w["label"] for w in windows if "RE-002-node115-rmp-encode-link" in w["evidence"]}
pairs = {
    "owned": [(0x227fec0, 0x2618300, 151, [0x25e8bf0, 0x25e8bf0, 0x25e9f10, 0x25e9f10]),
              (0x530b290, 0x5130220, 151, [0x57cf5d0, 0x57cf5d0, 0x57cfd20, 0x57cfd20])],
    "borrowed": [(0x22840b0, 0x2617f80, 186, [0x25e8750, 0x25e8bf0, 0x25e9c70, 0x25e9f10]),
                 (0x530fbd0, 0x5130030, 171, [0x57cf860, 0x57cf5d0, 0x57d00b0, 0x57cfd20])],
}
for mode, candidates in pairs.items():
    with tempfile.TemporaryDirectory() as tmp:
        funcs, keys, _ = collect(build(tmp, mode))
    wrapper = keys["jj"]
    name = funcs[wrapper][1][3]["symbol"].removeprefix(".text.")
    body, rel = funcs[name]
    check("SerializeMap15serialize_entry" in name and len(body) == 268, name)
    check([(f["offset"], f["kind"]) for f in rel] ==
          [(48, 4), (81, 4), (129, 4), (185, 4), (258, 2), (264, 9)], rel)
    roles = ["write_str", "write_str", "write_uint", "write_uint"]
    for f, role in zip(rel, roles + ["anon", "panic_const_add_overflow"], strict=True):
        check(role in f["symbol"], f)
    for s, caller, off, targets in candidates:
        parent = parents[caller]
        check("TaggedSerializer" in parent["symbol"] and parent["end"] == ends[caller], caller)
        check(any(f["offset"] == off and f["kind"] == 4 and "serialize_entry" in ref[1]
                  for f, ref in zip(parent["relocations"], parent["refers"], strict=True)), caller)
        site = caller + off - 1
        check(data(caller)[off-1] == 232 and site+5+struct.unpack_from("<i", data(caller), off)[0] == s, site)
        for i, t in enumerate(targets):
            check(roles[i] in labels[t] and t in ends, t)
            for j in range(i):
                check((rel[i]["symbol"] == rel[j]["symbol"]) == (t == targets[j]), t)
        location = 0x642c1e0 if s < 0x5000000 else 0x64a46c8
        edges = targets + [location, 0x64df520]
        check(relative[edges[-1]] == 0x1681da0, "overflow")
        loc = relative[location]
        check(elf[loc:loc+80].split(b"\0")[0].endswith(b"rmp-serde/src/encode.rs"), loc)
        check(slots(data(s), s, rel) == edges and compare(body, data(s), rel)["relocation_qualified"], s)
        canonical = candidates[0][0]
        reuse = [audit["site"](image, s, canonical, f, f["symbol"]) for f in rel[:4]] if s != canonical else []
        passed = not any(row["result"] in audit["FAIL"] for row in reuse)
        attempts.append(dict(start=s, caller=caller, site=site, mode=mode, canonical=canonical,
                             edges=edges, reuse=reuse, accepted=passed))
        print(mode, hex(s), hex(site), [row["result"] for row in reuse], passed)
        if passed:
            register(s, name, mode, edges, dict(caller=caller, site=site, reuse=reuse, wrapper=wrapper))
check([r["start"] for r in records] == [0x227fec0, 0x530b290, 0x22840b0], "audit")
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), attempts=attempts, records=records)),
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
