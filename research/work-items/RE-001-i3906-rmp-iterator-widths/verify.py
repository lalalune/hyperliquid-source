"""Verify four row scales and two outer tags at equal function length."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x3006f50 41 0x3909130 0x656488 [35, 35, 234, 234, 234, 125, 125]', '0x3014530 41 0x3909130 0x657774 [35, 35, 234, 234, 234, 125, 125]', '0x3012550 12 0x390feb0 0x65749c [35, 35, 234, 234, 234, 125, 125]', '0x3018560 22 0x390e8f0 0x657e90 [35, 35, 234, 234, 234, 125, 125]', '0x300b150 48 0x3904b80 0x656a54 [35, 35, 234, 234, 234, 147, 147]', '0x300f600 48 0x3904b80 0x656fe8 [35, 35, 234, 234, 234, 147, 147]', 'registered 6 1410 1303 1290']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-iterator-widths.json")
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
    ident = f"node115-rmp-iterator-widths-{s:x}"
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
                         label=f"MessagePack iterator width cleanup model, original type unknown ({name})",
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
compiled = {n:build(source.replace("WIDTH",str(n)),"tag" if n==48 else "") for n in (12,22,41,48)}
for s,n,table,tree,caller,sites,disps in [
    (0x3006f50,41,0x656488,0x3909130,0x3352840,[0x3353bef,0x3353c50,0x3353c62],[88,200,200]),
    (0x3014530,41,0x657774,0x3909130,0x32c00d0,[0x32c0898,0x32c08c9,0x32c08d6],[40,0,0]),
    (0x3012550,12,0x65749c,0x390feb0,0x3389430,[0x3389bf8,0x3389c29,0x3389c36],[40,0,0]),
    (0x3018560,22,0x657e90,0x390e8f0,0x3204290,[0x3204a58,0x3204a89,0x3204a96],[40,0,0]),
    (0x300b150,48,0x656a54,0x3904b80,0x3387290,[0x338882c,0x338883e,0x3388869],[288,112,176]),
    (0x300f600,48,0x656fe8,0x3904b80,0x334d170,[0x334e440,0x334e47e,0x334e493],[80,352,152])]:
    funcs,offsets = compiled[n]
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields = [22,40,143 if n==48 else 142,167 if n==22 else 164,215]
    for f,p,kind,symbol in zip(rel,fields,[2,4,9,9,4],
            [".rodata.first","Owned","_rjem_sdallocx","_rjem_sdallocx","dying_next"],strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    for d in (tree,0x3025e80):
        prior, = [w for w in windows if w["start"]==d and w["end"]==ends[d]]
        check(sha(data(d))==prior["target_body_sha256"],d)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    check(calls==[(pc,f"rdi, [rsp + {d:#x}]" if d else "rdi, rsp")
                  for pc,d in zip(sites,disps,strict=True)],calls)
    print(hex(s),n,hex(tree),hex(table),offsets)
    register(s,"first",f"stride {n}",[table,0x3025e80,slot,slot,tree],
             dict(caller=caller,sites=sites,width=n,table_offsets=offsets))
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
