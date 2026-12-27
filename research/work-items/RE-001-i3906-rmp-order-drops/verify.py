"""Check order reader cleanup field positions and error tables."""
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

EXPECTED_OFFLINE_LOG_EXACT = ["0x300c620 4883c710 ['0x3190d40', '0x3226a70'] 0x656ba4 [32, 32, 132, 132, 132, 110, 110]", "0x300c6b0 4883c710 ['0x32642d0', '0x32c1970'] 0x656bc0 [32, 32, 129, 129, 129, 107, 107]", "0x300da10 4883c710 ['0x30480b0', '0x32e8ad0'] 0x656df0 [32, 32, 129, 129, 129, 107, 107]", "0x3011310 4883c710 ['0x304a010', '0x30c99e0'] 0x6572c0 [32, 32, 129, 129, 129, 107, 107]", 'registered 4 527 451 447']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-order-drops.json")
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
    ident = f"node115-rmp-order-drops-{s:x}"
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
                         label=f"MessagePack order reader cleanup model, original type unknown ({name})",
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


cases = [
    (0x300c620, 0x656ba4, [51973440, 52587120], [0x3192ecd, 0x3192ee4, 0x3192f08, 0x3228bfd, 0x3228c14, 0x3228c38], [1064, 1064, 784, 1064, 1064, 784]),
    (0x300c6b0, 0x656bc0, [52839120, 53221744], [0x3266361, 0x32663f2, 0x3266407, 0x32c3a01, 0x32c3a92, 0x32c3aa7], [608, 608, 384, 608, 608, 384]),
    (0x300da10, 0x656df0, [50626736, 53381840], [0x30494d4, 0x30494e9, 0x3049506, 0x32e9ef4, 0x32e9f09, 0x32e9f26], [192, 1072, 688, 192, 1072, 688]),
    (0x3011310, 0x6572c0, [50634768, 51157472], [0x304b707, 0x304b734, 0x304b751, 0x30cb0d7, 0x30cb104, 0x30cb121], [360, 1032, 816, 360, 1032, 816]),
]
source = (here/"probe.rs").read_text()

for s,table,caller,sites,disps in cases:
    funcs,offsets = build(source.replace("WORDS","10" if s==0x300c620 else "6"))
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    edges = [table,0x3025e80,slot,slot,slot]
    for f,symbol,kind in zip(rel,(".rodata.first","Owned")+("_rjem_sdallocx",)*3,(2,4,9,9,9),strict=True):
        check(symbol in f["symbol"] and f["kind"]==kind,f)
    ins = list(decoder.disasm(data(s),s))
    check(data(s)[32:36]==bytes.fromhex("4883c710"),s)
    check([i.disp for i in ins if i.mnemonic=="mov" and i.op_str.startswith("rsi, qword ptr")]==([80,120,16] if s==0x300c620 else [48,88,16]),s)
    check([i.op_str for i in ins if i.mnemonic=="shl"]==["rsi, 3","rsi, 5"],s)
    calls = []
    for origin in caller:
        ops = list(decoder.disasm(data(origin),origin))
        calls += [(i.address,ops[k-1].mnemonic,ops[k-1].op_str) for k,i in enumerate(ops)
             if i.mnemonic=="call" and i.op_str==hex(s)]
    check(calls==[(pc,"lea",f"rdi, [rsp + {d:#x}]") if d else (pc,"mov","rdi, rsp")
                  for pc,d in zip(sites,disps,strict=True)],calls)

    print(hex(s),data(s)[32:36].hex(),list(map(hex,caller)),hex(table),offsets)
    register(s,"first","inline error at +16",edges,
             dict(caller=caller,sites=sites,disps=disps,table=table,table_offsets=offsets))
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
