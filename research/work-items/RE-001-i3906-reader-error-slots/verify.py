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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x3f244f0 0x312818 2 2 0x3f3bf00', 'second 0x3f2ce00 0x313484 2 2 0x3f41200', 'third 0x3f1ddb0 0x311f14 4 10 0x3f3a380', 'registered 3 375 310 303']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-reader-error-slots.json")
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
    ident = f"node115-reader-error-slots-{s:x}"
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
                         label=f"reader error slot cleanup model, original type unknown ({name})",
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
        return extract(obj, "first|second|third|Good|dispose")


source = (here / "probe.rs").read_text()
funcs = build(source)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
io = 0x3f38b20
prior, = [w for w in windows if w["start"]==io and w["end"]==ends[io]]
check(sha(data(io))==prior["target_body_sha256"],io)
for name,s,caller,success,tag,payload,sites in [
        ("first",0x3f244f0,0x3f79910,0x3f3bf00,24,24,[(0x3f79d3b,336),(0x3f79d4d,336)]),
        ("second",0x3f2ce00,0x3f578c0,0x3f41200,8,8,[(0x3f57c78,120),(0x3f57c87,120)]),
        ("third",0x3f1ddb0,0x3fd7b40,0x3f3a380,0,16,[(0x3fd929b,760),(0x3fd92ad,760),
                                                     (0x3fd92bf,1088),(0x3fd92d1,1088)])]:
    body,r = funcs[name]
    check([f["offset"] for f in r]==[44,62,71,94,113,121] and
          [f["kind"] for f in r]==[9,4,4,9,9,4],r)
    check(all(r[k]["symbol"]=="_rjem_sdallocx" for k in [0,3,4])
          and "Good" in r[1]["symbol"] and "dispose" in r[2]["symbol"] and r[5]["symbol"]=="_Unwind_Resume",r)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,i.operands[0].imm,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
    check([(pc,arg) for pc,d,arg in calls if d==s]==[(pc,f"rdi, [rsp + {disp:#x}]") for pc,disp in sites],s)
    direct = [(pc,d) for pc,d,_ in calls if d in (success,io)]
    check({d for pc,d in direct}=={success,io},caller)
    ins = list(decoder.disasm(data(s),s))
    check(ins[3].mnemonic=="cmp" and ins[3].operands[0].mem.disp==tag
          and ins[3].operands[1].imm==2 and any(i.mnemonic=="add" and
          i.reg_name(i.operands[0].reg)=="rdi" and i.operands[1].imm==payload for i in ins),s)
    a = tables[s]
    check(elf[a:a+16]==bytes.fromhex("ffff010c00460000460562004b320000"),a)
    print(name,hex(s),hex(a),len(sites),len(direct),hex(success))
    register(s,name,"boxed reader error",[slot,success,io,slot,slot,0x63f0a50],
             dict(caller=caller,tag=tag,payload=payload,lsda=a,sites=sites,direct=direct,
                  success_sha256=sha(data(success)),prior=prior["id"]))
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
