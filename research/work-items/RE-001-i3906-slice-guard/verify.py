"""Check the normal and unwind calls to the 88-byte row slice destructor."""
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
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['0x28fae0 0x2eea6e9 0x2ee7920 0x28f86c 0x2ee8820', "node115-rsc-2ee8820 100 934 ['0x64df4a0', '0x64df4a0', '0x64df4a0', '0x64616f0', '0x64df830', '0x6461720', '0x64df830', '0x64df4c0']", 'registered 1 86 72 70']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-slice-guard.json")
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
    ident = f"node115-slice-guard-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"88-byte row guard cleanup model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callee and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|items")


s, caller, child = 0x44e2e80, 0x447edf0, 0x44e0cd0
source = (here / "probe.rs").read_text()
funcs = build(source)
s, caller, child = 0x2ee7920, 0x2eea5d0, 0x2ee8820
body, fields = funcs["second"]
check(len(body) == 86 and [(r["offset"],r["kind"]) for r in fields] ==
      [(20,4),(45,9),(74,9),(82,4)], fields)
check("items" in fields[0]["symbol"] and fields[3]["symbol"] == "_Unwind_Resume"
      and all(r["symbol"] == "_rjem_sdallocx" for r in fields[1:3]), fields)
local = funcs[fields[0]["symbol"].removeprefix(".text.")][0]
prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
src = prior["source"]
off = src["offset"]
old = Path(src["path"]).read_bytes()[off:off+src["length"]]
rel = json.loads(Path(prior["relocations"]["path"]).read_text())
for key in prior["relocations"]["pointer"]:
    rel = rel[key]
check(sha(old) == src["body_sha256"] and len(old) == 934 and
      compare(old,data(child),rel)["relocation_qualified"], child)
check(slots(data(child),child,rel) == [0x2ecf610,0x64616f0,0x6461720,0x2ee7f30], child)
refs = [i.address+i.size+i.disp for i in decoder.disasm(data(child),child) if "rip" in i.op_str]
check(refs == [slot]*3+[0x64616f0,0x64df830,0x6461720,0x64df830,0x64df4c0], refs)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
a,b = tables[caller],tables[s]
check(elf[a:a+11] == bytes.fromhex("ff9b150111f00105910200"), a)
check(elf[b:b+12] == bytes.fromhex("ffff010810083700183e0000"), b)
ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
pc = caller+273+8
check(ops[caller+240].operands[0].imm == child and ops[pc-5].op_str == "rdi, [rsp + 8]"
      and ops[pc].operands[0].imm == s and ops[pc+8].operands[0].imm == 0x2ee76e0
      and ops[pc+16].operands[0].imm == 0x63f0a50, pc)
print(hex(a),hex(pc),hex(s),hex(b),hex(child))
print(prior["id"],len(local),len(old),[hex(v) for v in refs])
register(s, "second", "88-byte rows", [child,slot,slot,0x63f0a50],
         dict(caller=caller,call=pc,lsda=[a,b],child_window=prior["id"],references=refs,local_length=len(local)))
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
