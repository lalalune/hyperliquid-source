"""Follow both failed connection allocations into the map cleanup."""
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
shard = Path("research/byte-windows/node-runtime-connection-map-drop.json")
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
    ident = f"node115-connection-map-drop-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="node-runtime", dependency="rust-alloc",
                         label=f"connection map cleanup model, original type unknown ({name})",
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
def build(source,opt=3):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", f"-Copt-level={opt}", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|tree|Linear")


source = (here / "probe.rs").read_text(encoding="utf-8")
funcs = build(source)
s,tree,linear = 0x2aa69c0,0x247b3b0,0x2501670
body,r = funcs["second"]
check([(f["offset"],f["kind"]) for f in r]==[(27,4),(39,4),(68,9),(101,9),(109,4)],r)
check(r[2]["symbol"]==r[3]["symbol"]=="_rjem_sdallocx" and r[4]["symbol"]=="_Unwind_Resume",r)
control,cr = build(source,2)["second"]
diff = compare(control,data(s),cr)["non_relocation_difference_offsets"]
check(diff and diff[0]==49,diff)
small,sr = funcs[r[0]["symbol"].removeprefix(".text.")]
queue,qr = funcs[r[1]["symbol"].removeprefix(".text.")]
check(compare(small,data(tree),sr)["relocation_qualified"] and slots(data(tree),tree,sr)==
      [0x244cd00,0x2437be0,0x244cd00,0x2431ed0,0x63f0a50,0x64df4c0],tree)
check(len(queue)==265 and len(data(linear))==281,linear)
prior, = [w for w in windows if w["start"]==linear and w["end"]==ends[linear]]
src = prior["source"]
off = src["offset"]
old = Path(src["path"]).read_bytes()[off:off+src["length"]]
info = prior["relocations"]
rel = json.loads(Path(info["path"]).read_bytes())
for key in info["pointer"]:
    rel = rel[key]
check(sha(old)==src["body_sha256"] and compare(old,data(linear),rel)["relocation_qualified"],linear)
panic = 0x64df4c0
check(slots(data(linear),linear,rel)==[0x24b4d50]*3+[panic,0x24b4d50,0x24ae430,0x63f0a50,panic,panic],linear)
tables = {int(row["start_va"],16):int(row["lsda_va"],16)
          for row in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if row["lsda_va"]}
check(elf[tables[s]:tables[s]+16]==bytes.fromhex("ffff010c001f00001f0c4e002b460000"),s)
sites = [0x2ad4dc0,0x2ad5020]
for caller in sites:
    a = tables[caller]
    check(elf[a+23:a+29]==bytes.fromhex("a40310920400"),a)
    ops = {i.address-caller:i for i in decoder.disasm(data(caller),caller)}
    check(ops[425].op_str=="esi, 0x38" and ops[430].mnemonic=="call"
          and ops[530].op_str=="r14, rax" and ops[533].op_str=="rdi, [rsp + 0x28]"
          and ops[538].operands[0].imm==s,caller)
    print(hex(caller),hex(a),hex(caller+538))
print(len(small),len(queue),len(old),diff)
register(s,"second","connection construction failure",[tree,linear,slot,slot,0x63f0a50],
         dict(callers=sites,prior=prior["id"],local_linear=len(queue),control_diff=diff))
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
