"""Follow both spot stream landing pads to the same FlatMap destructor."""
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
shard = Path("research/byte-windows/assets-spot-stream-drop.json")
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
    out = []
    for r in rel:
        check(0 <= r["offset"] <= len(body) - 4, "slot extent")
        out.append(s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0])
    return out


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
    ident = f"node115-spot-stream-drop-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="assets", dependency="rust-core",
                         label=f"spot iterator cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=4", "-Cllvm-args=-inline-threshold=150", "-Cllvm-args=-inlinehint-threshold=480", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        objs = path.glob("probe.probe.*.rcgu.o")
        return {n:v for obj in objs for n,v in extract(obj, "destroy|drop_in_place").items()}


base = here.parent / "RE-004-node115-spot-iterator-compiled" / "probe.rs"
library = base.read_text().split("pub fn root")[0].split("use std::collections",1)[1]
source = (here / "probe.rs").read_text().replace("unsafe fn destroy", "use std::collections"+library+"unsafe fn destroy")
funcs = build(source)
s,inner,caller = 0x22fe930,0x2313440,0x2359710
name, = [n for n,(body,_) in funcs.items() if "FlatMap" in n and len(body)==105]
body,r = funcs[name]
check([x["offset"] for x in r]==[39,47,69,87,95,101] and [x["kind"] for x in r]==[9,4,4,4,4,9],r)
check(r[0]["symbol"]=="_rjem_sdallocx" and r[1]["symbol"]==r[2]["symbol"]==r[3]["symbol"]
      and r[4]["symbol"]=="_Unwind_Resume" and "panic_in_cleanup" in r[5]["symbol"],r)
child,rel = funcs[r[1]["symbol"].removeprefix(".text.")]
panic = 0x64df4c0
resume = 0x63f0a50
check(compare(child,data(inner),rel)["relocation_qualified"]
      and slots(data(inner),inner,rel)==[0x2444c50]*5+[resume,panic,panic],inner)
tables = {int(row["start_va"],16):int(row["lsda_va"],16)
          for row in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if row["lsda_va"]}
a,b = tables[s],tables[caller]
check(elf[a:a+22]==bytes.fromhex("ff9b1501102b08490033200000530863015b0e00007f"),a)
check(elf[b:b+21]==bytes.fromhex("ff9b550150170a8604002195010000b6010b9b0400"),b)
ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
for pc,dest in [(0x235972c,0x22b3d40),(0x23597cc,0x22b3d40),(0x235991c,s),(0x2359933,s)]:
    check(ops[pc].mnemonic=="call" and ops[pc].operands[0].imm==dest,pc)
check(ops[0x2359919].op_str=="rdi, r14" and ops[0x235992e].op_str=="rdi, [rsp + 0x50]",caller)
print(sha(base.read_bytes()),hex(a),hex(b),hex(inner),len(child),sha(child))
register(s,name,"two live inner slots",[slot,inner,inner,inner,resume,panic],
         dict(caller=caller,lsda=a,caller_lsda=b,inner_source=sha(child),library=sha(base.read_bytes())))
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
