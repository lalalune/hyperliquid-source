"""Bind each reader slot to the corresponding direct cleanup edges."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x3f2e150 0x313664 2 6', 'second 0x3f2f1c0 0x3137f4 1 10', 'registered 2 360 303 296']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-reader-success-layout.json")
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
    ident = f"node115-reader-success-layout-{s:x}"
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
                         label=f"reader success layout cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        objects = path.glob("probe.probe.*.rcgu.o")
        return {k:v for obj in objects for k,v in extract(obj, "first|second|Front|Back|dispose").items()}


source = (here / "probe.rs").read_text()
funcs = build(source)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
io, resume, panic = 0x3f38b20, 0x63f0a50, 0x64df4c0
front, back = 0x3f418a0, 0x3f403b0
check(relative[panic]==0x1680cab,panic)
prior, = [w for w in windows if w["start"]==io and w["end"]==ends[io]]
check(sha(data(io))==prior["target_body_sha256"],io)
symbols = {slot:"_rjem_sdallocx",io:"dispose",resume:"_Unwind_Resume",panic:"panicking",
           front:"Front",back:"Back"}
for name,s,offsets,edges,lsda,callers in [
    ("first",0x3f2e150,[48,94,140,163,182,190],[slot,slot,io,slot,slot,resume],
     "ffff010b8b0105a701009001320000",
     [(0x3f4e580,256,[0x3f4e94d,0x3f4e95f]),(0x3f54f90,256,[0x3f5535d,0x3f5536f])]),
    ("second",0x3f2f1c0,[49,63,78,87,110,129,137,148,156,162],
     [slot,front,back,io,slot,slot,resume,back,resume,panic],
     "ff9b21011c370c8d010043130000560572005b350000900108a0010198010e0000",
     [(0x3f64390,336,[0x3f6484b,0x3f64870])])]:
    body,rel = funcs[name]
    for f,off,d in zip(rel,offsets,edges,strict=True):
        check(f["offset"]==off and symbols[d] in f["symbol"] and
              f["kind"]==(9 if d in (slot,panic) else 4),f)
    contexts = []
    for caller,disp,sites in callers:
        ops = list(decoder.disasm(data(caller),caller))
        calls = [(i.address,i.operands[0].imm,k) for k,i in enumerate(ops)
                 if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
        check([pc for pc,d,k in calls if d==s]==sites,s)
        for pc,d,k in calls:
            if d==s:
                check(ops[k-1].mnemonic=="lea" and ops[k-1].op_str==f"rdi, [rsp + {disp:#x}]",pc)
        targets = [d for pc,d,k in calls]
        check(targets.count(io)==1,caller)
        if name=="second":
            check(targets.count(front)==3 and targets.count(back)==2,caller)
        contexts.append(dict(caller=caller,sites=sites,disp=disp,direct=[(pc,d) for pc,d,k in calls]))
    if name=="first":
        left,right = [[d for pc,d in c["direct"]] for c in contexts]
        check([i for i,(x,y) in enumerate(zip(left,right,strict=True)) if x!=y]==[5],s)
    a = tables[s]
    check(elf[a:a+len(lsda)//2]==bytes.fromhex(lsda),a)
    print(name,hex(s),hex(a),len(callers),len(rel))
    register(s,name,"reader success layout",edges,dict(lsda=a,callers=contexts,prior=prior["id"]))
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
