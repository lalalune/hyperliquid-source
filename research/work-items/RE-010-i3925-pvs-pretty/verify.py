"""Check the ParentVaultState pretty JSON writer and both word loads."""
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


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/vaults-pvs-pretty.json")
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
    ident = f"node115-pvs-pretty-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="vaults",
                         label=f"Pretty JSON field: {key}",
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


def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


base = here.parent / "RE-008-node115-staking-pretty-json-pair/harness"
vendor = Path("src/node-runtime/vendor").resolve()
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    shutil.copytree(base, p / "probe")
    src = p / "probe/src/main.rs"
    old = "pub struct Delegations { pub user_to_delegations: HM<[u64; 5]>, pub validator_to_state: HM<[u64; 6]> }"
    new = "pub struct Delegations { pub mptc: u64, pub ptc: u64 }"
    check(old in src.read_text(), old)
    src.write_text(src.read_text().replace(old, new))
    triple = "x86_64-unknown-linux-gnu"
    flags = f"-Csave-temps --remap-path-prefix={vendor}/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
                    "--offline", "--locked", "--quiet", "--target", triple, "--manifest-path",
                    str(p / "probe/Cargo.toml"), "--", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p/"target").resolve())))
    objects = list((p/"target"/triple/"release/deps").glob("staking_json_pretty-*.staking_json_pretty.*.rcgu.o"))
    pool = dict(item for obj in objects for item in literals(obj))
    (name, (body, fields)), = [(k, v) for obj in objects for k, v in extract(obj, "Delegations").items()]
    keys = [pool[fields[i]["symbol"]] for i in (0, 2)]
    check(keys == [b"mptc", b"ptc"], keys)
    check(fields[1]["symbol"] == fields[3]["symbol"], "same numeric entry")
    name = stable(name)
    funcs[name] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e0b08] == 0x5c54800 and relative[0x64df520] in ends, "slots")
point = 0x64bcba8
start = ro + relative[point]
length, line, column = struct.unpack_from("<QII", elf, loc+point+8)
check(elf[start:start+length].endswith(b"serde_json/src/ser.rs") and (line, column) == (2022, 9), point)
tail = [0x5b56530, 0x64e0b08, 0x5963a10, point, 0x64df520]
s = 0x5b064c0
ops = {i.address: (i.mnemonic, i.op_str) for p in (0x5670e50, s, 0x5093e30) for i in decoder.disasm(data(p), p)}
check(ops[0x5670e64] == ("lea", "rsi, [rip - 0x4d476d4]") and ops[0x5670e6b] == ("mov", "edx, 3"), "pvs key")
check(ops[0x5670eaa] == ("call", hex(s)) and elf[ro+0x929797:ro+0x92979a] == b"pvs", "parent")
check(ops[s+114] == ("add", "rbx, 8") and ops[0x5093e80] == ("call", "0x4dfe400"), "words")
expected = [0x45a030, 0x5093e30, 0x93eb4e, 0x5093e30] + tail
for address, key in zip(expected[::2], keys):
    check(elf[ro+address:ro+address+len(key)] == key, address)
diff = compare(body, data(0x5b07530), fields)["non_relocation_difference_offsets"]
check(diff == [90, 117, 131], diff)
register(s, name, "pvs (mptc, ptc)", expected, dict(parent=0x5670e50, site=0x5670eaa, control=diff))
print(hex(s), "mptc ptc", diff)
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
def _unwrap_to_evidence(w, ev):
    cur = w
    while cur.get("evidence") != ev and "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur

for file, data in files.items():
    if emit:
        file.write_bytes(data)
    elif file == shard:
        live_doc = json.loads(file.read_bytes())
        exp_doc = json.loads(data)
        check(live_doc.get("schema_version") == exp_doc.get("schema_version"), file)
        check(len(live_doc["windows"]) == len(exp_doc["windows"]), file)
        for lw, ew in zip(live_doc["windows"], exp_doc["windows"]):
            check((lw["start"], lw["end"], lw["target_body_sha256"]) == (ew["start"], ew["end"], ew["target_body_sha256"]), file)
            check(_unwrap_to_evidence(lw, str(evidence)) == ew, file)
    elif file == index:
        live_db = json.loads(file.read_bytes())
        exp_db = json.loads(data)
        check(live_db == exp_db, file)
    else:
        check(file.read_bytes() == data, file)
