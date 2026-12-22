"""Trace paired daily streams through both observer exits and unwind."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/foundation-daily-liner-exits.json")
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
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-daily-liner-exits-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Optional daily stream release: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, caller and file cleanup",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-008-i3926-rpc-store-constructor"
meta = (prior / "records.json").read_bytes()
check(sha(meta) == "2b2be1cea2c54aa04f7c3e5556ef0caebd96734b5184107e5e82322a96fb1ca3", "prior records")
ref = json.loads(meta)["records"][17]
off = ref["source_offset"]
body = (prior / "bodies.bin").read_bytes()[off:off+369]
check(ref["start"] == 0x4f34f60 and sha(body) == ref["source_body_sha256"], "compiler section")
fields = [{k: v for k, v in f.items() if k != "destination"} for f in ref["relocations"]]
base = [f["destination"] for f in ref["relocations"]]
check(slots(data(ref["start"]), ref["start"], fields) == base, "reference")
name = "Option<DailyLiner> drop glue, store build record 17"
funcs = {name: (body, fields)}
rows = [
    (0x16e71a0, 0x16e6f60, 0x16fc520, 0x16e5e90, 0x16e6ff0),
    (0x1c5f970, 0x1c5dce0, 0x2337a10, 0x1c54340, 0x1c5dd70),
    (0x26b5490, 0x26b1800, 0x2337a10, 0x26a8b80, 0x26b1cc0),
    (0x34ae830, 0x34ac9d0, 0x41d42a0, 0x34a38e0, 0x34aca60),
    (0x36e0740, 0x36dc870, 0x41d42a0, 0x36ceb70, 0x36dcb80),
    (0x475ccd0, 0x475cbf0, 0x4779700, 0x475ca40, 0x475cc80),
    (0x4763890, 0x47637b0, 0x4779700, 0x4763620, 0x4763840),
]
for s, parent, writer, buffer, directory in rows:
    ops = {i.address-parent: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
    check(ops[78] == ("lea", "rdi, [rbx + 0x98]") and ops[90] == ops[115] ==
          ("add", "rbx, 0x148"), "stream offsets")
    check(ops[85] == ops[125] == ("call", hex(s)) and ops[107] == ("jmp", hex(s)), "parent exits")
    check(ends[buffer]-buffer == 103 and ends[directory]-directory == 79, "cleanup extents")
    check(ends[writer]-writer in (442,482), "buffered writer")
    sub = {i.address: i for a in (buffer, directory) for i in decoder.disasm(data(a), a)}
    call = sub[buffer+22]
    check(call.mnemonic == "call" and call.op_str == hex(writer), "shared writer")
    call = sub[directory+7]
    check(call.mnemonic == "call" and call.address+call.size+call.disp == base[8], "directory slot")
    expected = base.copy()
    expected[3], expected[14], expected[17] = writer, buffer, directory
    check(compare(body, data(s), fields)["relocation_qualified"] and
          [i for i, (x,y) in enumerate(zip(slots(data(s), s, fields),base)) if x != y]
          == [3,14,17], "reference substitution")
    print(hex(s), hex(parent), hex(writer), hex(buffer), hex(directory))
    register(s, name, f"observer {hex(parent)}", expected,
             dict(parent=parent, member_offsets=[152,328], exit_offsets=[85,107,125]))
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
        check(file.read_bytes() == data, file)
