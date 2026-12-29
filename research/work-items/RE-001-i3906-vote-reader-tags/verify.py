"""Compare the 134 and 135 reader cleanups against their own caller edges."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x3f351d0 135 0x314294 4 3', 'first 0x3f366a0 135 0x3144ec 2 2', 'second 0x3f35760 134 0x314304 2 6', 'registered 3 422 342 334']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-vote-reader-tags.json")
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
    ident = f"node115-vote-reader-tags-{s:x}"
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
                         label=f"vote reader cleanup model, original type unknown ({name})",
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
        return extract(obj, "first|second|global|Value|Action|dispose")


source = (here / "probe.rs").read_text()
funcs = build(source)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
io = 0x3f38b20
prior, = [w for w in windows if w["start"]==io and w["end"]==ends[io]]
check(sha(data(io))==prior["target_body_sha256"],io)
resume = 0x63f0a50
global_drop,action,value = 0x3f30760,0x3f3ee20,0x3f29320
for name,s,caller,sites in [
        ("first",0x3f351d0,0x405be20,[(0x405cb66,392),(0x405cb7b,392),(0x405cbdc,888),(0x405cbf1,888)]),
        ("first",0x3f366a0,0x3f76870,[(0x3f76c3a,296),(0x3f76c4c,568)]),
        ("second",0x3f35760,0x3f536d0,[(0x3f53aee,344),(0x3f53b18,648)])]:
    body,r = funcs[name]
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,i.operands[0].imm,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
    check([(pc,arg) for pc,d,arg in calls if d==s]==[(pc,f"rdi, [rsp + {disp:#x}]") for pc,disp in sites],s)
    a = tables[s]
    tag = struct.unpack_from("<I",body,6)[0]
    if name=="first":
        check(tag==135 and elf[a:a+16]==bytes.fromhex("ffff010c00450000450561004a320000"),a)
        edges = [slot,global_drop,io,slot,slot,resume]
        required = {global_drop,io}
    else:
        check(tag==134 and elf[a:a+28]==bytes.fromhex(
            "ff9b21011c35088e01003d1a0000570573005c3f00009b0105a80101"),a)
        edges = [slot,action,value,io,slot,slot,resume,value,resume,0x64df4c0]
        check(r[2]["symbol"]==r[7]["symbol"] and body.count(struct.pack("<I",240))==2,r)
        required = {action,value,io}
    for f,d in zip(r,edges,strict=True):
        check(f["kind"]==(9 if d in (slot,0x64df4c0) else 4),f)
        if d==slot:
            check(f["symbol"]=="_rjem_sdallocx",f)
        if d==resume:
            check(f["symbol"]=="_Unwind_Resume",f)
    direct = [(pc,d) for pc,d,_ in calls if d in required]
    check({d for pc,d in direct}==required,caller)
    if caller==0x3f76870:
        check((0x3f76a1f,0x405be20) in [(pc,d) for pc,d,_ in calls],caller)
    print(name,hex(s),tag,hex(a),len(sites),len(direct))
    register(s,name,"reader tag "+str(tag),edges,
             dict(caller=caller,tag=tag,lsda=a,sites=sites,direct=direct,
                  targets={hex(d):sha(data(d)) for d in sorted(required)}))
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
