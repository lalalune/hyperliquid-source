"""Check compiler output, both allocator references and direct caller arguments."""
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

EXPECTED_OFFLINE_LOG_EXACT = ["0x50eea40 124 ['0x50fd060', '0x50fddd0', '0x50feb20', '0x50ffa5f']", "0x50eef30 124 ['0x4fea9c9', '0x4fea9f1']", "0x50f23b0 124 ['0x50fd07c', '0x50fddec', '0x50feb3c', '0x50ffa74']", 'registered 3 372 348 348']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-vec-optional-144.json")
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
    ident = f"node115-vec-optional-144-{s:x}"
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
                         label=f"vec optional 144 model, original type unknown ({name})",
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
def build(source, shifted):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", *(["--cfg","shifted"] if shifted else []), "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first"))
        return funcs


cases = [
    (0x50eea40, [
        (0x50fc360, 0x50fd060, "lea", "rdi, [rsp + 0x20]"),
        (0x50fd0e0, 0x50fddd0, "lea", "rdi, [rsp + 0x20]"),
        (0x50fde50, 0x50feb20, "lea", "rdi, [rsp + 0x20]"),
        (0x50feba0, 0x50ffa5f, "lea", "rdi, [rsp + 0x20]"),
    ]),
    (0x50eef30, [
        (0x4fea6a0, 0x4fea9c9, "lea", "rdi, [rsp + 0x20]"),
        (0x4fea6a0, 0x4fea9f1, "lea", "rdi, [rsp + 0x20]"),
    ]),
    (0x50f23b0, [
        (0x50fc360, 0x50fd07c, "lea", "rdi, [rsp + 0x20]"),
        (0x50fd0e0, 0x50fddec, "lea", "rdi, [rsp + 0x20]"),
        (0x50fde50, 0x50feb3c, "lea", "rdi, [rsp + 0x20]"),
        (0x50feba0, 0x50ffa74, "lea", "rdi, [rsp + 0x20]"),
    ]),
]
source = (here/"probe.rs").read_text()
for s,sites in cases:
    funcs = build(source,s==0x50eef30)
    body,rel = funcs["first"]
    check(len(rel)==2 and all(f["kind"]==9 and "_rjem_sdallocx" in f["symbol"] for f in rel),s)
    ops = list(decoder.disasm(data(s),s))
    check(any(i.mnemonic=="mov" and i.op_str.startswith("r13, qword ptr [rip") and
              i.address+i.size+i.disp==slot for i in ops),s)
    check(any(i.mnemonic=="jmp" and i.address+i.size+i.disp==slot for i in ops),s)
    check(any(i.mnemonic=="lea" and i.op_str.startswith("r12,") and i.disp==40 for i in ops),s)
    check(any(i.mnemonic=="add" and i.op_str=="r12, 0x90" for i in ops),s)
    check(any(i.mnemonic=="neg" for i in ops),s)
    check(ops[5].disp==(24 if s==0x50eef30 else 0),s)
    observed = []
    for origin in sorted({row[0] for row in sites}):
        parent = list(decoder.disasm(data(origin),origin))
        observed.extend((origin,i.address,parent[j-1].mnemonic,parent[j-1].op_str)
                        for j,i in enumerate(parent) if i.mnemonic=="call" and i.op_str==hex(s))
    check(observed==sites,observed)
    print(hex(s),len(body),[hex(p) for _,p,_,_ in sites])
    register(s,"first","row stride 0x90",[slot,slot],
             dict(sites=[p for _,p,_,_ in sites],arguments=sites,stride=0x90,pointer_offset=40))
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
