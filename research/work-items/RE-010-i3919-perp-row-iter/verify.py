"""Check the signed and optional buffer variants through both iterator arms."""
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
shard = Path("research/byte-windows/exchange-perp-row-iter.json")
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
    ident = f"node115-perp-row-iter-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="rust-alloc",
                         label=f"perp row iterator cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=8", "-Cllvm-args=-inline-threshold=275", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        objs = path.glob("probe.probe.*.rcgu.o")
        return {n:v for obj in objs for n,v in extract(obj, "first|IntoIter|Row|Vec|tree|BTreeMap").items()}


tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
control = None
for file,s,deque,tree,step,sites in [
        ("probe.rs",0x2c8e4d0,0x24fd660,0x2483810,0x2448e50,[(0x2bf2ed0,0x2bf888b,0xd0)]),
        ("option.rs",0x5629d60,0x5858630,0x5251620,0x51dd330,
         [(0x54cfa90,0x54d556e,0x570),(0x54d57b0,0x54db22f,0x570)])]:
    funcs = build((here/file).read_text())
    body,r = funcs["first"]
    check([x["offset"] for x in r]==[21,54,64,101,109] and
          [x["kind"] for x in r]==[4,9,4,9,4],r)
    check(r[1]["symbol"]==r[3]["symbol"]=="_rjem_sdallocx" and r[4]["symbol"]=="_Unwind_Resume",r)
    queue_name,tree_name = (r[i]["symbol"].removeprefix(".text.") for i in (0,2))
    queue,q = funcs[queue_name]
    walk,t = funcs[tree_name]
    check(all(x["kind"]==9 and x["symbol"]=="_rjem_sdallocx" for x in q+[t[1]]),q)
    check(t[0]["symbol"]==t[2]["symbol"] and t[0]["kind"]==t[2]["kind"]==4,t)
    prior, = [w for w in windows if w["start"]==step and w["end"]==ends[step]]
    check(sha(data(step))==prior["target_body_sha256"] and len(data(step))==938,step)
    if control:
        check(body==control[0] and len(queue)-control[1]==48 and len(walk)-control[2]==16,file)
    control = body,len(queue),len(walk)
    a = tables[s]
    check(elf[a:a+12]==bytes.fromhex("ffff010811084a0019580000"),a)
    for caller,pc,disp in sites:
        ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
        check(ops[pc-8].op_str==f"rdi, [rsp + {disp:#x}]" and ops[pc].mnemonic=="call"
              and ops[pc].operands[0].imm==s,pc)
    print(file,hex(s),hex(a),len(queue),len(walk),prior["id"])
    register(s,"first","iterator selection",[deque,slot,tree,slot,0x63f0a50],
             dict(sites=sites,lsda=a,model=file))
    register(deque,queue_name,"ring segments",[slot,slot],dict(model=file))
    register(tree,tree_name,"tree values",[step,slot,step],dict(model=file,prior=prior["id"]))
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
