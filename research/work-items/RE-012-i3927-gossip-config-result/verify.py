"""Check both GossipConfigInner cleanups and all seven table entries."""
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
shard = Path("research/byte-windows/node-runtime-gossip-config-result.json")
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
    ident = f"node115-gossip-config-result-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="node-runtime", dependency="vendored-crates",
                         label=f"gossip config result cleanup model, original type unknown ({name})",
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
        funcs = {}
        offsets = []
        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|second"))
            raw = obj.read_bytes()
            rows = sections(raw)
            names = [r["name"] for r in rows]
            if ".rela.rodata.second" not in names:
                continue
            table = rows[names.index(".rela.rodata.second")]
            sym = rows[names.index(".symtab")]["offset"]
            for p,info,add in struct.iter_unpack("<QQq",raw[table["offset"]:table["offset"]+table["size"]]):
                section,value = struct.unpack_from("<HQ",raw,sym+24*(info>>32)+6)
                check(names[section]==".text.second" and info&0xffffffff==2 and p==4*len(offsets),p)
                offsets.append(value+add-p)
        return funcs,offsets


funcs,offsets = build((here/"probe.rs").read_text())
table = 0x7f3080
check(offsets==[31,31,106,106,106,85,85],offsets)
check([table+d-0x48525e0 for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
tree,error,io,resume = 0x5249e80,0x525c020,0x48722a0,0x63f0a50
symbols = {tree:"Tree",error:"Error",io:"dispose",slot:"_rjem_sdallocx",
           table:".rodata.second",resume:"_Unwind_Resume"}
for name,s,caller,sites,fields,edges in [
    ("first",0x525b870,0x5261d90,[(0x5263307,136),(0x526331c,136),(0x5263336,240),(0x5263348,240)],
     [17,40,71,90,109,117],[error,slot,slot,tree,slot,resume]),
    ("second",0x48525e0,0x48d0280,[(0x48d1841,168),(0x48d22e5,240),(0x48d22fa,168),(0x48d230f,168)],
     [18,36,68,81,102],[table,io,slot,tree,slot])]:
    body,rel = funcs[name]
    for f,off,d in zip(rel,fields,edges,strict=True):
        check(f["offset"]==off and symbols[d] in f["symbol"] and
              f["kind"]==(9 if d==slot else 2 if d==table else 4),f)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,i.operands[0].imm,k) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
    check([(pc,ops[k-1].mnemonic,ops[k-1].op_str) for pc,d,k in calls if d==s]==
          [(pc,"lea",f"rdi, [rsp + {disp:#x}]") for pc,disp in sites],s)
    direct = [(pc,d) for pc,d,k in calls if d in (tree,error)]
    check(sum(d==tree for pc,d in direct)==(6 if name=="first" else 5),caller)
    if name=="first":
        check(len(direct)==8 and elf[0x39c324:0x39c330]==bytes.fromhex("ffff01080d085e0015640000"),s)
    print(name,hex(s),len(sites),len(direct),offsets if name=="second" else [])
    register(s,name,"config result",edges,dict(caller=caller,sites=sites,direct=direct,
             table_offsets=offsets if name=="second" else []))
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
