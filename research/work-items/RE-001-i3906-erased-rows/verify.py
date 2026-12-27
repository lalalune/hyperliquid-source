"""Compare both row widths and the shared dynamic cleanup."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x3da61b0 235 0x3d86660 130 [101, 105, 162, 164]', 'second 0x3da6ec0 235 0x3d86660 130 [101, 105, 162, 164]', "['node115-w20-unattributed-b-3da61b0', 'node115-w20-unattributed-b-3d86660', 'node115-rsc-392dd50'] 0x335b70 0x335bd4", 'registered 3 454 390 390']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-erased-rows.json")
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
    ident = f"node115-erased-rows-{s:x}"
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
                         label=f"erased row cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=8", "-Cllvm-args=-inline-threshold=225", "-Cllvm-args=-inlinehint-threshold=480", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        objs = path.glob("probe.probe.*.rcgu.o")
        return {n:v for obj in objs for n,v in extract(obj, "first|second|Row|Vec|BTreeMap").items()}


source = (here / "probe.rs").read_text()
funcs = build(source)
first,second,small,large,row,tree = 0x4356650,0x4356b00,0x3da61b0,0x3da6ec0,0x3d86660,0x392dd50
resume,panic = 0x63f0a50,0x64df4c0
control = build(source.replace("l.align() <= l.size()", "l.size() >= l.align()"))
edges = [slot,slot,row,resume,panic]
for key,target in [("first",small),("second",large)]:
    body,outer = funcs[key]
    name = outer[0]["symbol"]
    loop,rel = funcs[name]
    check(compare(loop,data(target),rel)["relocation_qualified"] and slots(data(target),target,rel)==edges,name)
    check([r["offset"] for r in rel]==[33,178,212,225,231] and
          [r["kind"] for r in rel]==[9,9,4,4,9],rel)
    check(rel[0]["symbol"]==rel[1]["symbol"]=="_rjem_sdallocx" and rel[3]["symbol"]=="_Unwind_Resume",rel)
    shared,fields = funcs[rel[2]["symbol"]]
    check(compare(shared,data(row),fields)["relocation_qualified"] and
          slots(data(row),row,fields)==[slot,slot,resume],row)
    test,cr = control[control[key][1][0]["symbol"]]
    diff = compare(test,data(target),cr)["non_relocation_difference_offsets"]
    check(diff==[101,105,162,164],diff)
    print(key,hex(target),len(loop),hex(row),len(shared),diff)
check(outer[2]["symbol"]==outer[4]["symbol"],outer)
local = funcs[outer[2]["symbol"]][0]
check(len(local)==845 and len(data(tree))==849,tree)
prior = []
for target in (small,row,tree):
    w, = [w for w in windows if w["start"]==target and w["end"]==ends[target]]
    check(w["target_body_sha256"]==sha(data(target)),target)
    prior.append(w["id"])
caller = 0x4357650
ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
for pc,dest in [(0x4357773,second),(0x435778c,small),(0x435788a,second),(0x4357896,first)]:
    check(ops[pc].mnemonic=="call" and ops[pc].operands[0].imm==dest,pc)
check(ops[0x435776c].op_str==ops[0x4357883].op_str=="rdi, [rbx + 0x720]"
      and ops[0x435788f].op_str=="rdi, [rbx + 0x6f0]" and ops[0x4357782].op_str=="r15, [rbx + 0x6f8]",caller)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
a,b = tables[first],tables[second]
check(elf[a:a+12]==bytes.fromhex("ffff010811084000194e0000"),a)
check(elf[b:b+22]==bytes.fromhex("ff9b15011007053b000c5200005e086e01660e00007f"),b)
print(prior,hex(a),hex(b))
register(first,"first","optional 48-byte rows",[small,slot,slot,resume],dict(caller=caller,lsda=a))
register(second,"second","72-byte rows then tree",[large,slot,tree,slot,tree,resume,panic],
         dict(caller=caller,lsda=b,local_tree=len(local)))
register(large,name,"72-byte row loop",edges,dict(control_diff=diff,prior=prior))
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
