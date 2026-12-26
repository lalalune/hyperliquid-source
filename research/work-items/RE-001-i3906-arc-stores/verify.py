"""Check two shared stores and the element stride on allocation failure."""
import csv
import os
import re
import shutil
import tomllib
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

EXPECTED_OFFLINE_LOG_EXACT = ['stride 5 vs 6 221 224', 'registered 2 442 400 394']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-arc-stores.json")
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
    ident = f"node115-arc-stores-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation",
                         label=f"Shared store: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source, stride):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        (path / "payload.rs").write_text("pub struct Compact(pub Vec<[u8;5]>,pub usize); pub fn retain(x:std::sync::Arc<Compact>){drop(x)}".replace("u8;5","u8;"+str(stride)))
        subprocess.run(["rustc","+1.95.0","--target","x86_64-unknown-linux-gnu","--crate-type=rlib","-O","-Cembed-bitcode=yes","payload.rs"],cwd=tmp,check=True)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--extern","payload=libpayload.rlib","--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-instr-cost=7", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"store|scope"))
        return funcs


source = (here / "probe.rs").read_text()
funcs = build(source, 5)
control = build(source, 6)
name, = [k for k in funcs if k.endswith("5store")]
body, rel = funcs[name]
alt, fields = control[name]
check(len(body) == 221 and len(alt) == 224, "stride control")
check([(r["offset"], r["kind"]) for r in rel] == [
    (36, 9), (128, 4), (147, 9), (177, 9), (209, 9), (217, 4)], rel)
syms = [r["symbol"] for r in rel]
check(syms[0] == "_rjem_malloc" and syms[1].removeprefix(".text.") in funcs, syms)
check(syms[1].endswith("5scope") and "drop_slow" in syms[2], syms)
check("handle_alloc_error" in syms[3] and syms[4:] == ["_rjem_sdallocx", "_Unwind_Resume"], syms)
check([r["offset"] for r in fields] == [36, 128, 147, 177, 212, 220], fields)
print("stride 5 vs 6", len(body), len(alt))
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
bindings = {0x64df480: 0x6355830, 0x64e5f80: 0x5a8baa0, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30}
for slot, dest in bindings.items():
    check(relative[slot] == dest, slot)
for addr in (0x29dd5e0, 0x4f22400, 0x5a8baa0):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ro = sec[".rodata"]
at = ro["offset"] + 0x44f5d5 - ro["address"]
check(elf[at:at+37] == b"node/src/consensus/execution_state.rs", "path")
table = sec[".data.rel.ro"]
for s, scope, caller, site, ptr, disp in [
        (0x2502370, 0x29dd5e0, 0x2af7150, 0x2af76af, 0x6448190, 0x138),
        (0x5ab1c00, 0x4f22400, 0x4dfe6d0, 0x4dff610, 0x649cd28, 0x320)]:
    ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
    loc = ops[site-15]
    check(loc.mnemonic == "lea" and loc.op_str.startswith("rdx, [rip"), "location")
    check(loc.address + loc.size + loc.operands[1].mem.disp == ptr and relative[ptr] == 0x44f5d5, ptr)
    at = table["offset"] + ptr - table["address"]
    check(struct.unpack_from("<QII", elf, at+8) == (37, 153, 30), "location fields")
    check(ops[site-19].mnemonic == "add" and ops[site-19].op_str == "rdi, 0x10", "slot")
    check(ops[site-8].mnemonic == "lea" and ops[site-8].op_str == f"rsi, [rsp + {disp:#x}]", "value")
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), "store")
    register(s, name, hex(scope), [0x64df480, scope, 0x64e5f80, 0x64df490, 0x64df4a0, 0x63f0a50],
             dict(caller=caller, call=site, location=ptr, value_offset=disp, bindings=bindings,
                  control_sha256=sha(alt), control_length=len(alt)))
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
