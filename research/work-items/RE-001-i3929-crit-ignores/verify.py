"""Check the CritMsgIgnores file reader and both call sites."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x15039e0 CritMsgIgnores [719]', 'registered 1 869 779 769']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-crit-ignores.json")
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
    ident = f"node115-crit-ignores-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation",
                         label=f"base::fu::read_typed: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callers and type name",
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
base = here.parent / "RE-009-node115-file-utils"
vendor = Path("src/node-runtime/vendor").resolve()
funcs = {}
s = 0x15039e0
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder) / "h"
    for d in ("app", "base"):
        shutil.copytree(base / d, p / d)
    (p / "Cargo.toml").write_text((base / "Cargo.toml").read_text() +
        'shlex = { path = "../../../src/node115-db/vendor/shlex-1.3.0" }\n')
    shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
    f = p / "app/Cargo.toml"
    f.write_text("".join(l+"\n" for l in f.read_text().replace("2024", "2021").splitlines() if "tikv" not in l))
    f = p / "base/src/reads.rs"
    f.write_text(f.read_text().replace("BugAlertAcks", "CritMsgIgnores"))
    f = p / "app/src/main.rs"
    allocator = (here.parent / "RE-006-i3915-tracker-writers/probe.rs").read_text().split("fn main")[0]
    f.write_text(allocator + "".join(f.read_text().splitlines(True)[2:]))
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{vendor}"', "rustc", "-p", "app", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    objects = list((p/"target"/triple/"release/deps").glob("app-*.rcgu.o"))
    objects = [o for o in objects if o.read_bytes()[:4] == b"\x7fELF"]
    (obj, name, (body, fields)), = [(o, k, v) for o in objects for k, v in extract(o, "read_typed").items()
                                     if len(v[0]) == 869]
    pool = dict(item for o in objects for item in literals(o))
    check(pool[fields[19]["symbol"]] == b"CritMsgIgnores", "name")
    def label(k):
        return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", stable(k))
    name = label(name)
    funcs[name] = body, [dict(f, symbol=label(f["symbol"])) for f in fields]
expected = [0x64e0948, 0x64e0950, 0x14fcb40, 0x446b15, 0x14ce760, 0x43b857, 0x64df6e8, 0x14cbdd0,
            0x64e0938, 0x4659e5, 0x159fca0, 0x64e09b8, 0x1504130, 0x64e09c0, 0x15040b0, 0x1574840,
            0x15041b0, 0x64df4a0, 0x64df4a0, 0x4659d7, 0x149ede0, 0x1504280, 0x64df4a0, 0x64df4a0, 0x63f0a50]
for slot, dest in [(0x64e0948, 0x1500c10), (0x64e0950, 0x1500d20), (0x64df6e8, 0x141e3a0),
                   (0x64e0938, 0x5cab560), (0x64e09b8, 0x5ca4d50), (0x64e09c0, 0x5ca4940), (0x64df4a0, 0x635de30)]:
    check(relative[slot] == dest, slot)
check(elf[ro+0x4659d7:ro+0x4659e8] == b"CritMsgIgnoresrmp", s)
sites = [(0x1549950, 0x1549b79), (0x154a360, 0x154a535)]
for parent, site in sites:
    ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), site)
diff = compare(body, data(0x1503670), fields)["non_relocation_difference_offsets"]
check(diff == [719], diff)
register(s, name, "CritMsgIgnores", expected, dict(sites=sites, control=diff))
print(hex(s), "CritMsgIgnores", diff)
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
