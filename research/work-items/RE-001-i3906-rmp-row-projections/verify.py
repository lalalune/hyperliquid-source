"""Check by-address error dispatch and both row projection loops."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x3007600 344 0 0x3d8e1f0 0x297fe8 [97, 97, 179, 179, 179, 144, 144]', '0x3009f00 304 0 0x3d8e650 0x298284 [97, 97, 179, 179, 179, 144, 144]', '0x300ab00 328 0 0x3d8e910 0x298344 [97, 97, 179, 179, 179, 144, 144]', '0x300b5c0 512 0 0x3d90a50 0x2983b8 [97, 97, 176, 176, 176, 141, 141]', '0x300e400 1296 0 0x3d93110 0x298574 [97, 97, 179, 179, 179, 144, 144]', '0x300e6c0 152 0 0x3d93810 0x298594 [97, 97, 179, 179, 179, 144, 144]', '0x3011f60 328 24 0x3d8e910 0x2987e0 [46, 46, 179, 179, 179, 144, 144]', '0x3014130 352 0 0x3d85960 0x2989b8 [97, 97, 179, 179, 179, 144, 144]', '0x3014780 56 0 0x3d95850 0x298a10 [94, 94, 173, 173, 173, 138, 138]', '0x30166f0 288 0 0x3d964d0 0x298b78 [97, 97, 180, 180, 180, 145, 145]', '0x301ce30 104 0 0x3d838a0 0x2990e8 [94, 94, 173, 173, 173, 138, 138]', '0x301dbf0 352 32 0x3d85960 0x299218 [46, 46, 179, 179, 179, 144, 144]', 'registered 12 3254 2909 2870']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-row-projections.json")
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
    ident = f"node115-rmp-row-projections-{s:x}"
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
                         label=f"MessagePack row projection model, original type unknown ({name})",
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
def build(source, stride, prefix):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        skip = 2 if stride in (328,352) else 0
        (path / "probe.rs").write_text(source.replace("FULL", str(stride//8-skip)).replace("SKIP", str(skip)))
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "--cfg", f"row{stride}", *(["--cfg","prefixed"] if prefix else []) ,"probe.rs"], check=True, cwd=tmp)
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
    (0x3007600, 344, 0, 0x3d8e1f0, 0x656584, 0x2f440f0, [0x2f44b55, 0x2f44b64, 0x2f44b85], [32, 64, 32], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x3009f00, 304, 0, 0x3d8e650, 0x656840, 0x32e5990, [0x32e60c0, 0x32e60cf, 0x32e60eb], [0, 32, 0], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x300ab00, 328, 0, 0x3d8e910, 0x656990, 0x320c660, [0x320cd90, 0x320cd9f, 0x320cdbb], [0, 32, 0], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x300b5c0, 512, 0, 0x3d90a50, 0x656ac4, 0x2f43040, [0x2f43aa5, 0x2f43ab4, 0x2f43ad5], [32, 64, 32], "ff9b1901154005bf01004590010000d501108a0201e5012b0000"),
    (0x300e400, 1296, 0, 0x3d93110, 0x656ed0, 0x2f4d3e0, [0x2f4de45, 0x2f4de54, 0x2f4de75], [32, 64, 32], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x300e6c0, 152, 0, 0x3d93810, 0x656f08, 0x311f060, [0x311f790, 0x311f79f, 0x311f7bb], [0, 32, 0], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x3011f60, 328, 24, 0x3d8e910, 0x657410, 0x31dfa30, [0x31e03a5, 0x31e03b4, 0x31e03c3], [64, 16, 64], "ff9b190114007000007005c20100d5010f8d0201e4012f0000"),
    (0x3014130, 352, 0, 0x3d85960, 0x6576e8, 0x3229380, [0x3229ab0, 0x3229abf, 0x3229adb], [0, 32, 0], "ff9b1901154005c201004590010000d501108d0201e5012e0000"),
    (0x3014780, 56, 0, 0x3d95850, 0x6577e4, 0x3058a10, [0x3059140, 0x305914f, 0x305916b], [0, 32, 0], "ff9b1901153d05bc01004283010000c5010df70101d2012b0000"),
    (0x30166f0, 288, 0, 0x3d964d0, 0x657bb8, 0x2f4f410, [0x2f4fe75, 0x2f4fe84, 0x2f4fea5], [32, 64, 32], "ff9b1901154005c301004590010000d501108e0201e5012f0000"),
    (0x301ce30, 104, 0, 0x3d838a0, 0x6584b0, 0x3259070, [0x32597a0, 0x32597af, 0x32597cb], [0, 32, 0], "ff9b1901153d05bc01004283010000c5010df70101d2012b0000"),
    (0x301dbf0, 352, 32, 0x3d85960, 0x6585ac, 0x3268180, [0x3268d78, 0x3268d87, 0x3268d99], [232, 16, 232], "ff9b190114007000007005c20100d5010f8d0201e4012f0000"),
]
source = (here/"probe.rs").read_text()
compiled = {key:build(source,*key) for key in sorted({(c[1],c[2]) for c in cases})}
tables = {int(r["start_va"],16):int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}
panic,resume = 0x64df4c0,0x63f0a50
check(relative[panic]==0x1680cab,panic)
for s,stride,prefix,child,table,caller,sites,disps,lsda in cases:
    funcs,offsets = compiled[stride,prefix]
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    io = 0x3025e80
    edges = ([table,io,child] if prefix else [child,table,io])+[slot,child,slot,resume,panic]
    symbols = {table:".rodata.first",io:"Owned",child:"Payload",slot:"_rjem_sdallocx",
               resume:"_Unwind_Resume",panic:"panicking"}
    for f,d in zip(rel,edges,strict=True):
        check(symbols[d] in f["symbol"] and f["kind"]==(2 if d==table else 9 if d in (slot,panic) else 4),f)
    ops = list(decoder.disasm(data(caller),caller))
    calls = [(i.address,ops[k-1].mnemonic,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    check(calls==[(pc,"lea",f"rdi, [rsp + {d:#x}]") if d else (pc,"mov","rdi, rsp")
                  for pc,d in zip(sites,disps,strict=True)],calls)
    a = tables[s]
    check(elf[a:a+len(lsda)//2]==bytes.fromhex(lsda),a)
    ins = list(decoder.disasm(data(s),s))
    check(sum(i.mnemonic=="lea" and i.disp==stride for i in ins)==2,s)
    check(sum(i.mnemonic=="call" and i.op_str==hex(child) for i in ins)==2,child)
    print(hex(s),stride,prefix,hex(child),hex(a),offsets)
    register(s,"first",f"stride {stride}, prefix {prefix}",edges,
             dict(caller=caller,sites=sites,disps=disps,lsda=a,stride=stride,prefix=prefix,
                  child=child,child_sha256=sha(data(child)),table=table,table_offsets=offsets))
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
