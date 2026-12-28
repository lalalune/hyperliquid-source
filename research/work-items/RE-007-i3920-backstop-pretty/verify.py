"""Check the pretty JSON field, enclosing keys and row scale."""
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
shard = Path("research/byte-windows/dex-registry-backstop-pretty.json")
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
    ident = f"node115-backstop-pretty-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="dex-registry",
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


ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64df520] == 0x1681da0 and relative[0x64df848] == 0x1681e40, "panic slots")
base = here.parent / "RE-009-node115-abci-multisig-signers-json/probe"
gm = here.parent / "RE-001-node115-priority-gm"
allocator = here.parent / "RE-006-i3915-tracker-writers/probe.rs"
vendor = Path("src/node-runtime/vendor").resolve()
funcs = {}
cases = [
    (0x433ceb0, "user_to_deposit", "Vec<([u8; 20], [u64; 2])>", 0x7caaba, 0x46557e0, 0x6487b70, 0x6487b58,
     b"hip3_backstop_liquidator_state", [(0x4501170, 0x4501180, 0x45011c6)],
     [(161, 'rax, [rbx + rbx*4]'), (170, 'rax, [rcx + rax*8]')]),
 ]
for s, key, model, literal, entry, first, second, outer, calls, scale in cases:
    with tempfile.TemporaryDirectory(dir="work") as folder:
        p = Path(folder) / "input/probe"
        for crate in ("sig", "app"):
            (p / crate / "src").mkdir(parents=True)
            lines = (base / crate / "Cargo.toml").read_text(encoding="utf-8").splitlines()
            (p / crate / "Cargo.toml").write_text("".join(l+"\n" for l in lines if "tikv" not in l), encoding="utf-8")
        shutil.copyfile(base / "Cargo.toml", p / "Cargo.toml")
        shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
        lib = (gm / "lib.rs").read_text(encoding="utf-8").split("#[cfg(test)")[0]
        (p / "sig/src/lib.rs").write_text(lib.replace("gm: u64", f"{key}: {model}"), encoding="utf-8")
        app = "fn main" + (gm / "main.rs").read_text(encoding="utf-8").split("fn main")[1]
        (p / "app/src/main.rs").write_text(allocator.read_text(encoding="utf-8").split("fn main")[0] +
                                            app.replace("gm: 42", f"{key}: Vec::new()"), encoding="utf-8")
        triple = "x86_64-unknown-linux-gnu"
        flags = f"-Csave-temps --remap-path-prefix={vendor}/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
        subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                        "--config", f'source.vendored.directory="{vendor}"', "rustc", "-p", "app", "--release",
                        "--offline", "--locked", "--quiet", "--target", triple, "--manifest-path",
                        str(p / "Cargo.toml"), "--", "-Clinker=true"], check=True,
                       env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p/"target").resolve())))
        objects = list((p/"target"/triple/"release/deps").glob("app-*.sig-*.*.rcgu.o"))
        pool = dict(item for obj in objects for item in literals(obj))
        (name, (body, fields)), = [(k, v) for obj in objects for k, v in extract(obj, "GossipPriority").items()]
        check(pool[fields[0]["symbol"]] == key.encode() == elf[ro+literal:ro+literal+len(key)], key)
        check(fields[2]["symbol"] == "memcpy", key)
        name = stable(name)
        funcs[name] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
    reserve = 0x43bd910
    expected = [literal, entry, 0x64df508] + [reserve]*4 + [first, 0x64df520, second, 0x64df848]
    for point, row in ((first, 2022), (second, 2032)):
        start = ro + relative[point]
        length, line, column = struct.unpack_from("<QII", elf, loc+point+8)
        check(elf[start:start+length].endswith(b"serde_json/src/ser.rs") and (line, column) == (row, 9), point)
    for parent, site, call in calls:
        ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
        lea = ops[site]
        addr = ro+site+lea.size+lea.disp
        check(lea.mnemonic == "lea" and elf[addr:addr+len(outer)] == outer, site)
        check(any(i.op_str == f"edx, {len(outer):#x}" for j, i in ops.items() if site < j < site+15), site)
        check(ops[call].mnemonic == "call" and ops[call].op_str == hex(s), call)
    ops = {i.address-entry: i.op_str for i in decoder.disasm(data(entry), entry)}
    check(all(ops[i] == arg for i, arg in scale), entry)
    diff = compare(body, data(0x3bf0420), fields)["non_relocation_difference_offsets"]
    check(diff == [95], diff)
    register(s, name, key, expected, dict(parents=calls, outer=outer.decode(), model=model, control=diff))
    print(hex(s), key, hex(entry), diff)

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
