"""Bind the owning iterator calls for three MessagePack map layouts."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['wide 0x187a060 0x2446d20 3 [56, 56, 234, 234, 234, 158, 158]', 'wide 0x484ed30 0x51e5790 3 [56, 56, 234, 234, 234, 158, 158]', 'base 0x187b690 0x2444fa0 3 [56, 56, 250, 250, 250, 159, 159]', 'base 0x4850340 0x51e06d0 3 [56, 56, 250, 250, 250, 159, 159]', 'shifted 0x1883440 0x2444fa0 3 [57, 57, 250, 250, 250, 160, 160]', 'shifted 0x4857e90 0x51e06d0 3 [57, 57, 250, 250, 250, 160, 160]', 'registered 6 1474 1366 1354']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-map-iteration.json")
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
    ident = f"node115-rmp-map-iteration-{s:x}"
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
                         label=f"MessagePack map iteration cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", *(["--cfg",mode] if mode else []),"probe.rs"], check=True, cwd=tmp)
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
compiled = {mode:build(source,mode) for mode in ("wide","","shifted")}
for mode,s,caller,tree,table,sites in [
    ("wide",0x187a060,0x190d4f0,0x2446d20,0x4acd34,[0x190efef,0x190f004,0x190f019]),
    ("wide",0x484ed30,0x4959f00,0x51e5790,0x7f2bcc,[0x495b9ff,0x495ba14,0x495ba29]),
    ("",0x187b690,0x1bca8a0,0x2444fa0,0x4acf48,[0x1bcc01b,0x1bcc030,0x1bcc045]),
    ("",0x4850340,0x48ee840,0x51e06d0,0x7f2dc4,[0x48effbb,0x48effd0,0x48effe5]),
    ("shifted",0x1883440,0x1be8310,0x2444fa0,0x4ad974,[0x1be8fd1,0x1be8fe0,0x1be8ff2]),
    ("shifted",0x4857e90,0x4b97dc0,0x51e06d0,0x7f37f0,[0x4b98a81,0x4b98a90,0x4b98aa2])]:
    funcs,offsets = compiled[mode]
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields,disps = {"wide":([43,61,154,175,215],[160,216,216]),
                    "":([43,61,155,176,231],[184,184,240]),
                    "shifted":([44,62,156,177,231],[256,8,256])}[mode]
    symbols = [".rodata.first","dispose","_rjem_sdallocx","_rjem_sdallocx","dying_next"]
    for f,p,kind,symbol in zip(rel,fields,[2,4,9,9,4],symbols,strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    prior, = [w for w in windows if w["start"]==tree and w["end"]==ends[tree]]
    check(len(data(tree))==938 and sha(data(tree))==prior["target_body_sha256"],tree)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,ops[k-1].mnemonic,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    check(calls==[(pc,"lea","rdi, [rsp + "+(hex(d) if d>9 else str(d))+"]")
                  for pc,d in zip(sites,disps,strict=True)],calls)
    print(mode or "base",hex(s),hex(tree),len(calls),offsets)
    io = 0x189e140 if s<0x2000000 else 0x48722a0
    register(s,"first",mode or "base",[table,io,slot,slot,tree],
             dict(caller=caller,sites=sites,disps=disps,prior=prior["id"],table_offsets=offsets))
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
