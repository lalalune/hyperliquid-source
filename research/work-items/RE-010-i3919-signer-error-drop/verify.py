"""Bind the signer error table to the whole allocation and payload drops."""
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
shard = Path("research/byte-windows/exchange-signer-error-drop.json")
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
    ident = f"node115-signer-error-drop-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="rust-core",
                         label=f"signer error cleanup model, original type unknown ({name})",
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
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=2", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "boxed|Trace|Payload|dispose")


source = (here / "probe.rs").read_text()
funcs = build(source)
s,child,trace,io = 0x3f46d10,0x3f41600,0x3f80af0,0x3f38b20
table,ctor,front = 0x6484678,0x4303370,0x3f46d80
check([relative[table+k] for k in range(0,48,8)] ==
      [s,0x4302fa0,0x4302fc0,0x4303090,front,0x4302fb0],table)
ops = list(decoder.disasm(data(ctor),ctor))
lea, = [i for i in ops if i.mnemonic=="lea" and i.op_str.startswith("rax, [rip")]
check(lea.address+lea.size+lea.operands[1].mem.disp==table and
      any(i.op_str=="edi, 0x50" for i in ops),ctor)
check(data(0x4302fa0).startswith(bytes.fromhex("488d4738")),table)
ro = sec[".data.rel.ro"]
off = 0x647dcd0+ro["offset"]-ro["address"]
check(relative[0x647dcd0]==child and struct.unpack_from("<QQ",elf,off+8)==(24,8),child)
prior = []
for target in (ctor,front,trace,io):
    w, = [w for w in windows if w["start"]==target and w["end"]==ends[target]]
    check(w["target_body_sha256"]==sha(data(target)),target)
    prior.append(w["id"])
calls = [i.operands[0].imm for i in decoder.disasm(data(front),front)
         if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
check(calls==[trace,0x63f0a50],calls)
body,r = funcs["boxed"]
name = r[1]["symbol"].removeprefix(".text.")
payload,p = funcs[name]
check(r[1]["symbol"]==r[3]["symbol"] and "panic_in_cleanup" in r[4]["symbol"],name)
check([f["offset"] for f in r+p]==[18,27,50,62,70,89,97,90,112,135,154,162],r)
check([f["kind"] for f in r+p]==[4,4,9,4,9,9,4,9,4,9,9,4],p)
check(all(f["symbol"]=="_rjem_sdallocx" for f in [r[2],r[5],p[0],p[2],p[3]])
      and r[6]["symbol"]==p[4]["symbol"]=="_Unwind_Resume",r)
sizes = [len(funcs[f["symbol"].removeprefix(".text.")][0]) for f in (r[0],p[1])]
check(sizes==[220,15],sizes)
tables = {int(row["start_va"],16):int(row["lsda_va"],16)
          for row in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if row["lsda_va"]}
a,b = tables[s],tables[child]
check(elf[a:a+22]==bytes.fromhex("ff9b150110110536001a054a003d054401422300007f"),a)
check(elf[b:b+13]==bytes.fromhex("ffff01096f058b010074320000"),b)
print(hex(table),hex(a),hex(b),prior,sizes)
register(s,"boxed","whole error",[trace,child,slot,child,0x64df4c0,slot,0x63f0a50],
         dict(table=table,lsda=a,prior=prior,local_lengths=sizes))
register(child,name,"payload",[slot,io,slot,slot,0x63f0a50],dict(table=0x647dcd0,lsda=b))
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
