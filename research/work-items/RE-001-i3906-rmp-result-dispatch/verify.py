"""Verify eight conditional tail transfers and their seven-way tables."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['first 0x188bb30 0x187b3e0 0x4ae65c 2 [38, 38, 68, 68, 68, 47, 47]', 'first 0x188bb80 0x187b4b0 0x4ae678 2 [38, 38, 68, 68, 68, 47, 47]', 'second 0x1899500 0x1892760 0x4afb08 3 [38, 38, 68, 68, 68, 47, 47]', 'second 0x189ad80 0x1892760 0x4afdc4 2 [38, 38, 68, 68, 68, 47, 47]', 'first 0x4860460 0x4850090 0x7f44d8 2 [38, 38, 68, 68, 68, 47, 47]', 'first 0x48604b0 0x4850160 0x7f44f4 2 [38, 38, 68, 68, 68, 47, 47]', 'second 0x486da50 0x4867020 0x7f5930 3 [38, 38, 68, 68, 68, 47, 47]', 'second 0x486f150 0x4867020 0x7f5bd0 2 [38, 38, 68, 68, 68, 47, 47]', 'registered 8 552 436 424']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-result-dispatch.json")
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
    ident = f"node115-rmp-result-dispatch-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body)[1:] == branches(dst)[1:], key)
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
                         label=f"MessagePack result cleanup model, original type unknown ({name})",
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
def build(source, name):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", *(["--cfg", "tag"] if name=="second" else []), "probe.rs"], check=True, cwd=tmp)
        funcs = {}
        offsets = []
        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|second"))
            raw = obj.read_bytes()
            rows = sections(raw)
            names = [r["name"] for r in rows]
            if (".rela.rodata."+name) not in names:
                continue
            table = rows[names.index((".rela.rodata."+name))]
            sym = rows[names.index(".symtab")]["offset"]
            for p,info,add in struct.iter_unpack("<QQq",raw[table["offset"]:table["offset"]+table["size"]]):
                section,value = struct.unpack_from("<HQ",raw,sym+24*(info>>32)+6)
                check(names[section]==".text."+name and info&0xffffffff==2 and p==4*len(offsets),p)
                offsets.append(value+add-p)
        return funcs,offsets


source = (here/"probe.rs").read_text()
compiled = {name:build(source,name) for name in ("first","second")}
for name,s,caller,success,table,sites in [
    ("first",0x188bb30,0x191f8e0,0x187b3e0,0x4ae65c,[(0x19206ff,336),(0x192070e,16),(0x1920720,336)]),
    ("first",0x188bb80,0x1925700,0x187b4b0,0x4ae678,[(0x192651f,336),(0x192652e,16),(0x1926540,336)]),
    ("second",0x1899500,0x1a24370,0x1892760,0x4afb08,[(0x1a2543f,1296),(0x1a25478,240),(0x1a25495,512)]),
    ("second",0x189ad80,0x194fc40,0x1892760,0x4afdc4,[(0x1950594,624),(0x19505a6,352),(0x19505b8,896)]),
    ("first",0x4860460,0x4ab2f30,0x4850090,0x7f44d8,[(0x4ab3d4f,336),(0x4ab3d5e,16),(0x4ab3d70,336)]),
    ("first",0x48604b0,0x4b17350,0x4850160,0x7f44f4,[(0x4b1816f,336),(0x4b1817e,16),(0x4b18190,336)]),
    ("second",0x486da50,0x4a038d0,0x4867020,0x7f5930,[(0x4a0499f,1296),(0x4a049d8,240),(0x4a049f5,512)]),
    ("second",0x486f150,0x4a01350,0x4867020,0x7f5bd0,[(0x4a01ca4,624),(0x4a01cb6,352),(0x4a01cc8,896)])]:
    funcs,offsets = compiled[name]
    body,rel = funcs[name]
    check(offsets==[38,38,68,68,68,47,47],offsets)
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    prior, = [w for w in windows if w["start"]==success and w["end"]==ends[success]]
    check(sha(data(success))==prior["target_body_sha256"],success)
    for f,(p,kind,symbol) in zip(rel,[(8,4,"State"),(25,2,".rodata."+name),
                                     (43,4,"dispose"),(64,9,"_rjem_sdallocx")],strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    branch = "jno" if name=="first" else "jne"
    check(branches(body)[0]==(6,branch,12) and branches(data(s))[0]==(6,branch,success-s),s)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,i.operands[0].imm,k) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
    check([(pc,ops[k-1].mnemonic,ops[k-1].op_str) for pc,d,k in calls if d==s]==
          [(pc,"lea",f"rdi, [rsp + {disp:#x}]") for pc,disp in sites],s)
    direct = [pc for pc,d,k in calls if d==success]
    check(len(direct)==(3 if s in (0x486da50,0x1899500) else 2),caller)
    print(name,hex(s),hex(success),hex(table),len(direct),offsets)
    register(s,name,"MessagePack result",[success,table,0x189e140 if s<0x2000000 else 0x48722a0,slot],
             dict(caller=caller,sites=sites,direct=direct,prior=prior["id"],table_offsets=offsets))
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
