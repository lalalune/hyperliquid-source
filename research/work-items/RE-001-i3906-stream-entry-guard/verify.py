"""Bind both stream collector exits to the slice loop and its unwind fallback."""

EXPECTED_OFFLINE_EXACT = ['0x34cd70 0x34cd24 node115-zforks-w3-rust-core-474dc90 192 277 [82]', 'registered 2 256 220 220']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-stream-entry-guard.json")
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
    ident = f"node115-stream-entry-guard-{s:x}"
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
                         label=f"descriptor stream entry cleanup model, original type unknown ({name})",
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
        return extract(obj, "second|items|Entry|Vec")


s, caller, child = 0x44e2e80, 0x447edf0, 0x44e0cd0
source = (here / "probe.rs").read_text()
funcs = build(source)
outer, inner, entry, vec = 0x474e050, 0x474df40, 0x474dc90, 0x474de20
body, fields = funcs["second"]
check(len(body) == 92 and [r["offset"] for r in fields] == [20,48,80,88], fields)
name = fields[0]["symbol"].removeprefix(".text.")
loop, rel = funcs[name]
check(len(loop) == 164 and [r["offset"] for r in rel] == [32,53,141,154,160], rel)
check([r["kind"] for r in fields+rel] == [4,9,9,4,9,4,4,4,9], rel)
check(all(r["symbol"] == "_rjem_sdallocx" for r in [fields[1],fields[2],rel[0]])
      and fields[3]["symbol"] == rel[3]["symbol"] == "_Unwind_Resume"
      and "panic_in_cleanup" in rel[4]["symbol"], fields)
control = build(source.replace("First(String)", "First"))[name][0]
diff = [i for i,(a,b) in enumerate(zip(loop,control,strict=True)) if a != b]
check(diff == [82] and loop[82] == 6 and control[82] == 230, diff)
nested = rel[2]["symbol"].removeprefix(".text.")
one, one_rel = funcs[nested]
check(one_rel[0]["symbol"] == rel[1]["symbol"] and len(one) == 58
      and compare(one,data(entry),one_rel)["relocation_qualified"]
      and slots(data(entry),entry,one_rel) == [vec,slot], nested)
prior, = [w for w in windows if w["start"] == entry and w["end"] == ends[entry]]
check(sha(data(entry)) == prior["target_body_sha256"], entry)
local = funcs[rel[1]["symbol"].removeprefix(".text.")][0]
sites = [[0x474d690,0x474d869],[0x474d890,0x474daca]]
for caller,pc in sites:
    ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
    check(ops[pc-5].op_str == "rdi, [rsp + 8]" and ops[pc].mnemonic == "call"
          and ops[pc].operands[0].imm == outer, pc)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
a,b = tables[outer],tables[inner]
check(elf[a:a+12] == bytes.fromhex("ffff010810083a0018440000"), a)
check(elf[b:b+9] == bytes.fromhex("ff9b19011334057900"), b)
print(hex(a),hex(b),prior["id"],len(local),len(data(vec)),diff)
register(outer, "second", "collector allocation", [inner,slot,slot,0x63f0a50],
         dict(sites=sites,lsda=a))
register(inner, name, "entry loop", [slot,vec,entry,0x63f0a50,0x64df4c0],
         dict(lsda=b,prior=prior["id"],entry_sha256=sha(one),control_diff=diff,local_length=len(local)))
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
