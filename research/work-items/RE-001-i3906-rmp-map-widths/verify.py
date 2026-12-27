"""Resolve the map width independently of the tree destructor."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x300c5b0 16 0x39340c0 0x656b88 [31, 31, 100, 100, 100, 61, 61]', '0x300cb30 64 0x3936850 0x656c30 [31, 31, 100, 100, 100, 61, 61]', '0x30109b0 16 0x3935670 0x65718c [31, 31, 100, 100, 100, 61, 61]', '0x30112a0 96 0x3932fd0 0x6572a4 [31, 31, 104, 104, 104, 61, 61]', '0x30118d0 20 0x392ea10 0x657384 [31, 31, 104, 104, 104, 61, 61]', '0x3011b20 21 0x3931e80 0x6573d8 [31, 31, 104, 104, 104, 61, 61]', '0x3011b90 32 0x3937960 0x6573f4 [31, 31, 100, 100, 100, 61, 61]', '0x3014250 56 0x3932310 0x657704 [31, 31, 100, 100, 100, 61, 61]', '0x3014bb0 24 0x392ea10 0x657854 [31, 31, 104, 104, 104, 61, 61]', '0x3015160 40 0x3937600 0x657950 [31, 31, 104, 104, 104, 61, 61]', '0x3015800 48 0x3938130 0x657a30 [31, 31, 104, 104, 104, 61, 61]', '0x3017120 24 0x392f260 0x657c60 [31, 31, 104, 104, 104, 61, 61]', '0x30174c0 96 0x3932fd0 0x657cd0 [31, 31, 104, 104, 104, 61, 61]', '0x301a160 16 0x39340c0 0x658130 [31, 31, 100, 100, 100, 61, 61]', '0x301d020 64 0x3936850 0x6584e8 [31, 31, 100, 100, 100, 61, 61]', '0x301f470 112 0x392e1f0 0x658830 [31, 31, 100, 100, 100, 61, 61]', '0x3020d30 112 0x392e1f0 0x658980 [31, 31, 100, 100, 100, 61, 61]', '0x3021010 96 0x392d320 0x6589b8 [31, 31, 104, 104, 104, 61, 61]', '0x3022010 112 0x392e1f0 0x658b40 [31, 31, 100, 100, 100, 61, 61]', '0x3022380 96 0x392d320 0x658bb0 [31, 31, 104, 104, 104, 61, 61]', '0x3022ec0 112 0x392e1f0 0x658d1c [31, 31, 100, 100, 100, 61, 61]', '0x3023290 96 0x392d320 0x658d8c [31, 31, 104, 104, 104, 61, 61]', 'registered 22 2266 1881 1826']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-map-widths.json")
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
    ident = f"node115-rmp-map-widths-{s:x}"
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
                         label=f"MessagePack map width cleanup model, original type unknown ({name})",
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


cases = [
    (0x300c5b0, 16, 0x656b88, 0x39340c0, 0x33be900, [0x33bf0c8, 0x33bf0f9, 0x33bf106]),
    (0x300cb30, 64, 0x656c30, 0x3936850, 0x3197450, [0x31988a3, 0x31988b5, 0x31988cc]),
    (0x30109b0, 16, 0x65718c, 0x3935670, 0x3143860, [0x3144028, 0x3144059, 0x3144066]),
    (0x30112a0, 96, 0x6572a4, 0x3932fd0, 0x333b880, [0x333c048, 0x333c079, 0x333c086]),
    (0x30118d0, 20, 0x657384, 0x392ea10, 0x33a9f90, [0x33aa758, 0x33aa789, 0x33aa796]),
    (0x3011b20, 21, 0x6573d8, 0x3931e80, 0x31f5170, [0x31f5938, 0x31f5969, 0x31f5976]),
    (0x3011b90, 32, 0x6573f4, 0x3937960, 0x331e590, [0x331ed58, 0x331ed89, 0x331ed96]),
    (0x3014250, 56, 0x657704, 0x3932310, 0x3366c00, [0x33673c8, 0x33673f9, 0x3367406]),
    (0x3014bb0, 24, 0x657854, 0x392ea10, 0x3223900, [0x32240c8, 0x32240f9, 0x3224106]),
    (0x3015160, 40, 0x657950, 0x3937600, 0x32f6c40, [0x32f7408, 0x32f7439, 0x32f7446]),
    (0x3015800, 48, 0x657a30, 0x3938130, 0x336ff60, [0x3370728, 0x3370759, 0x3370766]),
    (0x3017120, 24, 0x657c60, 0x392f260, 0x321e2e0, [0x321eaa8, 0x321ead9, 0x321eae6]),
    (0x30174c0, 96, 0x657cd0, 0x3932fd0, 0x3324390, [0x3324b58, 0x3324b89, 0x3324b96]),
    (0x301a160, 16, 0x658130, 0x39340c0, 0x3214370, [0x3214b38, 0x3214b69, 0x3214b76]),
    (0x301d020, 64, 0x6584e8, 0x3936850, 0x33c8970, [0x33c9138, 0x33c9169, 0x33c9176]),
    (0x301f470, 112, 0x658830, 0x392e1f0, 0x3151670, [0x3151e38, 0x3151e69, 0x3151e76]),
    (0x3020d30, 112, 0x658980, 0x392e1f0, 0x30c5820, [0x30c5fe8, 0x30c6019, 0x30c6026]),
    (0x3021010, 96, 0x6589b8, 0x392d320, 0x313d090, [0x313d858, 0x313d889, 0x313d896]),
    (0x3022010, 112, 0x658b40, 0x392e1f0, 0x309d120, [0x309ddd1, 0x309dde0, 0x309ddf2]),
    (0x3022380, 96, 0x658bb0, 0x392d320, 0x30f01f0, [0x30f0ea1, 0x30f0eb0, 0x30f0ec2]),
    (0x3022ec0, 112, 0x658d1c, 0x392e1f0, 0x3055b50, [0x3056801, 0x3056810, 0x3056822]),
    (0x3023290, 96, 0x658d8c, 0x392d320, 0x30c11b0, [0x30c1e61, 0x30c1e70, 0x30c1e82]),
]
source = (here/"probe.rs").read_text()
io = 0x3025e80
compiled = {}
for s,width,table,tree,caller,sites in cases:
    shifted = s in (0x3022010,0x3022380,0x3022ec0,0x3023290)
    key = (width,shifted)
    if key not in compiled:
        compiled[key] = build(source.replace("WIDTH",str(width)),"shifted" if shifted else "")
    funcs,offsets = compiled[key]
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields = [18,36,57,78,len(body)-5]
    symbols = [".rodata.first","Owned","Tree","_rjem_sdallocx","_rjem_sdallocx"]
    for f,p,kind,symbol in zip(rel,fields,[2,4,4,9,9],symbols,strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    for d in (tree,io):
        prior, = [w for w in windows if w["start"]==d and w["end"]==ends[d]]
        check(sha(data(d))==prior["target_body_sha256"],d)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,ops[k-1].mnemonic,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    disps = [256,8,256] if shifted else [8,120,80] if s==0x300cb30 else [40,0,0]
    def argument(d):
        if not d:
            return "mov","rdi, rsp"
        return "lea","rdi, [rsp + "+(hex(d) if d>9 else str(d))+"]"
    check(calls==[(pc,*argument(d)) for pc,d in zip(sites,disps,strict=True)],calls)
    print(hex(s),width,hex(tree),hex(table),offsets)
    register(s,"first",f"width {width}, shifted {shifted}",[table,io,tree,slot,slot],
             dict(caller=caller,sites=sites,width=width,shifted=shifted,table_offsets=offsets))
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
