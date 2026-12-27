"""Check both parent destructors and their partial cleanup pads."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x20e3fc ff9b1901152b05b301003086010000b60108c60101be010e00007f00', '0x2474870 849 845 False', '0x2478c60 849 849 False', '0x3da504 ff9b1901152b05b301003086010000b60108c60101be010e00007f00', '0x5246ec0 849 845 False', '0x5245100 849 849 False', 'registered 4 642 550 538']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-paired-map-cleanup.json")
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
    ident = f"node115-paired-map-cleanup-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core" if (name.startswith("_ZN4core3ptr") and "drop_in_place" in name) else "rust-alloc",
                         label=f"paired map cleanup model, original type unknown ({name})",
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
        return extract(obj, "second|tree|BTreeMap|parent|Outer|Parent")


source = (here / "probe.rs").read_text()
funcs = build(source)
body, fields = funcs["parent"]
name = fields[6]["symbol"].removeprefix(".text.")
wrapper, rel = funcs[name]
check(funcs["second"] == (wrapper,rel), name)
check([r["offset"] for r in fields] == [33,44,68,93,152,175,186,194,200],fields)
check([r["offset"] for r in rel] == [24,49,96,113],rel)
check([r["kind"] for r in fields+rel] == [9,4,9,9,4,9,4,4,9,9,9,4,9],fields)
check(all(r["symbol"] == "_rjem_sdallocx" for r in fields[:6]+rel if r["kind"]==9)
      and fields[4]["symbol"] == rel[2]["symbol"]
      and fields[7]["symbol"] == "_Unwind_Resume" and "panic_in_cleanup" in fields[8]["symbol"],name)
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
for pad,parent,small,large,location in [
        (0x2310210,0x2310290,0x2474870,0x2478c60,0x642fba8),
        (0x5956270,0x59562f0,0x5246ec0,0x5245100,0x64a36e8)]:
    a = tables[parent]
    check(elf[a:a+28] == bytes.fromhex("ff9b1901152b05b301003086010000b60108c60101be010e00007f00"),a)
    prior = []
    print(hex(a),elf[a:a+28].hex())
    for s,field in [(small,4),(large,1)]:
        local,r = funcs[fields[field]["symbol"].removeprefix(".text.")]
        print(hex(s),len(local),len(data(s)),len(local)==len(data(s)) and compare(local,data(s),r)["relocation_qualified"])
        w, = [w for w in windows if w["start"] == s and w["end"] == ends[s]]
        src = w["source"]
        off = src["offset"]
        old = Path(src["path"]).read_bytes()[off:off+src["length"]]
        info = w["relocations"]
        saved = json.loads(Path(info["path"]).read_bytes())
        for k in info["pointer"]:
            saved = saved[k]
        check(sha(old)==src["body_sha256"] and sha(data(s))==w["target_body_sha256"]
              and compare(old,data(s),saved)["relocation_qualified"],s)
        refs = [i.address+i.size+o.mem.disp for i in decoder.disasm(data(s),s)
                for o in i.operands if o.type==3 and i.reg_name(o.mem.base)=="rip"]
        check(refs == [slot]*4+[location,0x64df830],refs)
        prior.append(w["id"])
    register(pad,name,"prefix only",[slot,slot,small,slot],dict(parent=parent,tree=prior[0]))
    register(parent,"parent","two map fields",[slot,large,slot,slot,small,slot,pad,0x63f0a50,0x64df4c0],
             dict(trees=prior,lsda=a))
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
