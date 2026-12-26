"""Check adjusted success arguments against two direct calls per reader."""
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

EXPECTED_OFFLINE_LOG_EXACT = ["0x3008b90 a.add(3).cast::<u32>().read()==3 24 32 0x30253c0 ['0x33add7a', '0x33adf0a']", "0x3014730 a.add(1).cast::<u32>().read()==2 8 16 0x302e530 ['0x3216b4c', '0x3216da9']", "0x300b450 a.add(1).read()==1<<63 8 16 0x30288c0 ['0x326cc8d', '0x326cfbd']", "0x300d4b0 a.add(3).read()==1<<63 24 32 0x302c540 ['0x3065502', '0x30656c9']", "0x300d970 a.add(4).read()==1<<63 32 0 0x302b230 ['0x31de80c', '0x31de9b0']", "0x3019bf0 a.add(1).read()==1<<63 8 16 0x302f5e0 ['0x312d841', '0x312db39']", "0x301b670 a.add(3).read()==1<<63 24 32 0x302f6c0 ['0x3069a71', '0x3069bdd']", 'registered 7 513 417 401']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-adjusted-tail.json")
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
    ident = f"node115-rmp-adjusted-tail-{s:x}"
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
                         label=f"MessagePack adjusted tail cleanup model, original type unknown ({name})",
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
def build(source, mode):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=4", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", *(["--cfg",mode] if mode else []),"probe.rs"], check=True, cwd=tmp)
        funcs = {}
        offsets = []
        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|Tree"))
            raw = obj.read_bytes()
            rows = sections(raw)
            names = [r["name"] for r in rows]
            if ".rela.rodata.first" not in names:
                continue
            table = rows[names.index(".rela.rodata.first")]
            sym = rows[names.index(".symtab")]["offset"]
            for p,info,add in struct.iter_unpack("<QQq",raw[table["offset"]:table["offset"]+table["size"]]):
                section,value = struct.unpack_from("<HQ",raw,sym+24*(info>>32)+6)
                check(names[section]==".text.first" and info&0xffffffff==2 and p==4*len(offsets),p)
                offsets.append(value+add-p)
        return funcs,offsets


source = (here/"probe.rs").read_text()
cases = [
    (0x3008b90,3,4,3,0x30253c0,0x656610,0x33ad3f0,[0x33ae074,0x33ae083,0x33ae095],[800,120,800]),
    (0x3014730,1,2,2,0x302e530,0x6577c8,0x32164c0,[0x3216f45,0x3216f57,0x3216f66],[176,176,16]),
    (0x300b450,1,2,0,0x30288c0,0x656a8c,0x326c560,[0x326d1d6,0x326d1e8,0x326d1f7],[256,256,16]),
    (0x300d4b0,3,4,0,0x302c540,0x656d10,0x3064a60,[0x3065802,0x3065811,0x3065823],[760,40,760]),
    (0x300d970,4,0,0,0x302b230,0x656db8,0x31ddc10,[0x31deae6,0x31deaf8,0x31deb0a],[872,224,872]),
    (0x3019bf0,1,2,0,0x302f5e0,0x658088,0x312d140,[0x312dd2a,0x312dd3c,0x312dd4b],[240,240,16]),
    (0x301b670,3,4,0,0x302f6c0,0x6582d4,0x3068fd0,[0x3069df0,0x3069dff,0x3069e11],[336,24,336])]
for s,k,off,tag,success,table,caller,sites,disps in cases:
    cond = f"a.add({k}).cast::<u32>().read()=={tag}" if tag else f"a.add({k}).read()==1<<63"
    model = source.replace("CONDITION",cond).replace("OFFSET",str(off)).replace("SUCCESS",str(k))
    funcs,offsets = build(model,"")
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields = [len(body)-p for p in (53,35,26,5)]
    for f,p,kind,symbol in zip(rel,fields,[2,4,4,9],[".rodata.first","Owned","State","_rjem_sdallocx"],strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,i.operands[0].imm,ops[j-1].op_str) for j,i in enumerate(ops)
             if i.mnemonic=="call" and i.operands[0].type==capstone.x86.X86_OP_IMM]
    check([(pc,arg) for pc,d,arg in calls if d==s]==
          [(pc,f"rdi, [rsp + {v:#x}]") for pc,v in zip(sites,disps,strict=True)],s)
    direct = [pc for pc,d,arg in calls if d==success]
    check(len(direct)==2,caller)
    check(data(s)[fields[2]-2]==8*k and data(s)[fields[1]-2]==8*(off+1),s)
    print(hex(s),cond,8*k,8*off,hex(success),[hex(v) for v in direct])
    register(s,"first",cond,[table,0x3025e80,success,slot],
             dict(caller=caller,sites=sites,direct=direct,success_offset=8*k,error=8*off,
                  success_sha256=sha(data(success)),table_offsets=offsets))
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
