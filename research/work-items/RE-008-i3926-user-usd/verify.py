"""Check the UserUsd fields and both parents."""
import csv
import os
import re
import shutil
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
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/consensus-user-usd.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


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
    ident = f"node115-user-usd-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="l1-shared",
                         label=f"MessagePack field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and key",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))



def literals(obj):
    raw = obj.read_bytes()
    offset, = struct.unpack_from("<Q", raw, 40)
    count, = struct.unpack_from("<H", raw, 60)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, offset+64*i) for i in range(count)]
    table, = [h for h in headers if h[1] == 2]
    names = headers[table[6]][4]
    for pos, kind, _, n, value, length in struct.iter_unpack("<IBBHQQ", raw[table[4]:table[4]+table[5]]):
        if kind % 16 == 1 and 0 < n < count and 0 < length < 32:
            start = headers[n][4]+value
            yield raw[names+pos:raw.index(0, names+pos)].decode(), raw[start:start+length]


def literal_sections(obj):
    raw = obj.read_bytes()
    for item in sections(raw):
        start = item["offset"]
        yield item["name"], raw[start:start+item["size"]]


base = here.parent / "RE-008-node115-consensus-identity-batch-31/harness"
model = here.parent / "RE-008-i3926-vote-payment-5afe850/payload.rs"
funcs = {}
s = 0x5afce10
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder) / "stage/harness"
    shutil.copytree(base, p)
    shutil.copytree("src/node-runtime/vendor/rmp-serde-1.3.0", p / "rmp-local")
    f = p / "Cargo.toml"
    src = f.read_text().replace("../../../../src/node-runtime/vendor/rmp-serde-1.3.0", "rmp-local")
    f.write_text("".join(l+"\n" for l in src.splitlines() if "tikv" not in l))
    f = p / "rmp-local/src/encode.rs"
    f.write_text("".join(("    #[inline(never)]\n" if "fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, name:" in l else "")
                         + l for l in f.read_text().splitlines(True)))
    allocator = (here.parent / "RE-006-i3915-tracker-writers/probe.rs").read_text().split("fn main")[0]
    payload = "".join(l+"\n" for l in model.read_text().splitlines()[1:] if "global_allocator" not in l and "tikv" not in l)
    (p / "src/main.rs").write_text(allocator + payload.replace("destination:", "user:"))
    shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "consensus_rmp_batch31", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    objects = list((p/"target"/triple/"release/deps").glob("consensus_rmp_batch31-*.consensus_rmp_batch31*.rcgu.o"))
    objects = [o for o in objects if o.read_bytes()[:4] == b"\x7fELF"]
    (obj, name, (body, fields)), = [(o, k, v) for o in objects for k, v in extract(o, "VotePayment").items()
                                     if len(v[0]) == 335]
    pool = dict(literal_sections(obj))
    pool.update(literals(obj))
    expected = [0x57ce100, 0x57ceba0, 0x459fa4, 0x57cf860, 0x935ee7, 0x52f7bf0, 0x93eafc, 0x57cf860, 0x57d00b0]
    for i, key in ((2, b"user"), (4, b"Address"), (6, b"usd")):
        check(pool[fields[i]["symbol"]] == key == elf[expected[i]:expected[i]+len(key)], key)
        fields[i]["symbol"] = "rodata." + key.decode()
    def stable(label):
        label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
        return re.sub(r"\.llvm\.[0-9]+$", "", label)
    name = stable(name)
    funcs[name] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
ops = {i.address: i for p in (0x527f770, 0x536c740, s) for i in decoder.disasm(data(p), p)}
lea = ops[0x536c835]
check(elf[lea.address+lea.size+lea.disp] == ord("Q") and ops[0x536c83c].op_str == "edx, 1", "parent")
check(ops[0x536c853].op_str == "rsi, [r15 + 8]" and ops[0x5afceb6].op_str == "ecx, 7", "payload")
sites = [0x527fa68, 0x536c85f]
for site in sites:
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), site)
diff = compare(body, data(0x5afe850), fields)["non_relocation_difference_offsets"]
check(diff == [132], diff)
register(s, name, "UserUsd", expected, dict(sites=sites, control=diff))
print(hex(s), "user Address usd", diff)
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
