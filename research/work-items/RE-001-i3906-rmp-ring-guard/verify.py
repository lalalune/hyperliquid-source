"""Bind storage release to the saved capacity across deque unwind."""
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

EXPECTED_OFFLINE_EXACT = ['0x30105d0 208 0x4590b50 0x3937ca0 0x298718 [42, 42, 136, 136, 136, 87, 87]', '0x301b6c0 208 0x458b600 0x3931890 0x298f84 [42, 42, 136, 136, 136, 87, 87]', '0x301b780 208 0x458b600 0x3931890 0x298f98 [42, 42, 136, 136, 136, 87, 87]', '0x301b950 224 0x458bc60 0x39337c0 0x298fbc [42, 42, 136, 136, 136, 87, 87]', '0x301ba10 224 0x458bc60 0x39337c0 0x298fd0 [42, 42, 136, 136, 136, 87, 87]', '0x3023460 304 0x45909b0 0x3933320 0x299928 [42, 42, 136, 136, 136, 87, 87]', 'registered 6 1062 911 894']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-ring-guard.json")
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
    ident = f"node115-rmp-ring-guard-{s:x}"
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
                         label=f"MessagePack ring guard cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=4", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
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
source = (here/"probe.rs").read_text()
compiled = {n:build(source.replace("WORDS",str(n//8-1))) for n in (208,224,304)}
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
for s,caller,pc,width,table,tree,ring in [
    (0x30105d0,0x31b4c30,0x31b53f8,208,0x65711c,0x3937ca0,0x4590b50),
    (0x301b6c0,0x324eeb0,0x324f678,208,0x6582f0,0x3931890,0x458b600),
    (0x301b780,0x313d8b0,0x313e078,208,0x65830c,0x3931890,0x458b600),
    (0x301b950,0x3336880,0x3337048,224,0x658328,0x39337c0,0x458bc60),
    (0x301ba10,0x32bdee0,0x32be6a8,224,0x658344,0x39337c0,0x458bc60),
    (0x3023460,0x334e540,0x334ed08,304,0x658dc4,0x3933320,0x45909b0)]:
    funcs,offsets = compiled[width]
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields = [29,55,83,103,132,165,173]
    symbols = [".rodata.first","Owned","Tree","destroy","_rjem_sdallocx","_rjem_sdallocx","_Unwind_Resume"]
    for f,p,kind,symbol in zip(rel,fields,[2,4,4,4,9,9,4],symbols,strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    for d in (0x3025e80,tree,ring):
        prior, = [w for w in windows if w["start"]==d and w["end"]==ends[d]]
        check(sha(data(d))==prior["target_body_sha256"],d)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,ops[k-1].mnemonic,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    check(calls==[(pc,"lea","rdi, [rsp + 0x28]"),(pc+49,"mov","rdi, rsp"),(pc+62,"mov","rdi, rsp")],calls)
    a = tables[s]
    check(elf[a:a+17]==bytes.fromhex("ffff010d0066000066058e01006b460000"),a)
    ins = list(decoder.disasm(data(s),s))
    check(sum(i.mnemonic=="imul" and i.op_str==f"rsi, r15, {width:#x}" for i in ins)==2,s)
    print(hex(s),width,hex(ring),hex(tree),hex(a),offsets)
    register(s,"first",f"ring stride {width}",[table,0x3025e80,tree,ring,slot,slot,0x63f0a50],
             dict(caller=caller,sites=[pc,pc+49,pc+62],width=width,lsda=a,table_offsets=offsets))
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
