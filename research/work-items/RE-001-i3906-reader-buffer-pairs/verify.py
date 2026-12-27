"""Check both caller copies for each boxed-error or buffer-pair cleanup."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x3f27250 0x312bd4 [7467, 7488, 7509, 7530] [384, 696, 128, 696]', 'first 0x3f284a0 0x312d84 [3072, 3090, 3108, 3126] [608, 808, 608, 808]', 'first 0x3f2adf0 0x31316c [3791, 3809, 3827, 3845] [456, 856, 456, 856]', 'second 0x3f27190 0x312bc4 [8401, 8419, 8437, 8455] [688, 1104, 192, 1104]', 'third 0x3f2dcd0 0x313604 [960, 978] [240, 240]', 'registered 5 878 765 758']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-reader-buffer-pairs.json")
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
    ident = f"node115-reader-buffer-pairs-{s:x}"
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
    offset = archive_data.find(body)
    if offset < 0:
        offset = len(archive_data)
        archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"reader buffer pair cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=2","-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        objs = path.glob("probe.probe.*.rcgu.o")
        return {n:v for obj in objs for n,v in extract(obj, "first|second|third|dispose").items()}


source = (here / "probe.rs").read_text()
funcs = build(source)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
io = 0x3f38b20
prior, = [w for w in windows if w["start"]==io and w["end"]==ends[io]]
check(sha(data(io))==prior["target_body_sha256"],io)
for name,s,callers,disps in [
        ("first",0x3f27250,[0x3fe29b0,0x4068410],[384,696,128,696]),
        ("first",0x3f284a0,[0x408fc50,0x40f9950],[608,808,608,808]),
        ("first",0x3f2adf0,[0x4086e20,0x40bf270],[456,856,456,856]),
        ("second",0x3f27190,[0x4025960,0x409a820],[688,1104,192,1104]),
        ("third",0x3f2dcd0,[0x3f60f20,0x3f6ae40],[240,240])]:
    body,r = funcs[name]
    check([x["kind"] for x in r]==[9,9,4,9,9,4] and
          all(r[j]["symbol"]=="_rjem_sdallocx" for j in (0,1,3,4))
          and "dispose" in r[2]["symbol"] and r[5]["symbol"]=="_Unwind_Resume",r)
    a = tables[s]
    expected = bytes.fromhex("ffff010a7b059701008001320000" if name=="second" else "ffff010978059401007d320000")
    check(elf[a:a+len(expected)]==expected,a)
    positions = []
    for caller in callers:
        ops = list(decoder.disasm(data(caller),caller))
        calls = [(i.address-caller,ops[j-1]) for j,i in enumerate(ops)
                 if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM
                 and i.operands[0].imm==s]
        check(all(p.mnemonic=="lea" and p.op_str==f"rdi, [rsp + {d:#x}]"
                  for (_,p),d in zip(calls,disps,strict=True)),caller)
        positions.append([x for x,_ in calls])
    check(positions[0]==positions[1],positions)
    print(name,hex(s),hex(a),positions[0],disps)
    register(s,name,"two vectors or boxed error",[slot,slot,io,slot,slot,0x63f0a50],
             dict(callers=callers,offsets=positions[0],stack=disps,lsda=a,prior=prior["id"]))
print("registered", len(records), sum(r["end"]-r["start"] for r in records),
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
