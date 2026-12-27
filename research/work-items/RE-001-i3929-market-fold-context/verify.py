"""Check both market collection steps against the larger context layout."""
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


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/exchange-market-fold-context.json")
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
    ident = f"node115-market-fold-context-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="rust-alloc",
                         label=f"Market iterator: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16",
                        "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"try_fold"))
        return funcs


base = here.parent
keys = (base / "RE-010-node115-asset-key-try-fold/keys.rs").read_text().splitlines()
last, = [i for i, line in enumerate(keys) if line.startswith("pub struct Ex {")]
context = "\n".join(keys[2:last+1]).replace("tikv_jemallocator::Jemalloc", "std::alloc::System")
model = (base / "RE-001-node115-perp-asset-fold/probe.rs").read_text()
original = context + "\n" + model
variant = original.replace("0xdd", "0x24b").replace("+0x7c0", "+0x1330")
s, parent = 0x58686c0, 0x5b302c0
funcs = build(variant)
name, = [key for key, (b, _) in funcs.items() if len(b) == 498]
body, rel = funcs[name]
alt, = [(b, f) for b, f in build(original).values() if len(b) == 498]
check(compare(alt[0], data(0x2706300), alt[1])["relocation_qualified"], "original layout")
diff = compare(alt[0], data(s), alt[1])["non_relocation_difference_offsets"]
check(diff == [52, 53], diff)
check([struct.unpack_from("<I", b, 52)[0] for b in (alt[0], body)] == [0x7c0, 0x1330], "contexts")
check([r["offset"] for r in rel] == [75, 305, 494], rel)
check(rel[0]["symbol"] == "resolve" and "drop_in_place" in rel[1]["symbol"] and
      rel[2]["symbol"] == "_Unwind_Resume", "calls")
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e5b38] == 0x46aac00, "resolver")
ops = {i.address: (i.mnemonic, i.op_str) for p in (s, parent) for i in decoder.disasm(data(p), p)}
for pc, mnemonic, args in [
        (0x58686d5, "mov", "eax, dword ptr [rcx]"), (0x58686d7, "add", "rcx, 4"),
        (0x58686f1, "lea", "rdx, [rcx + 0x1330]"), (0x58686f8, "add", "rcx, 0x90"),
        (0x5868717, "cmp", "ebp, 0x1a2"), (0x586872d, "mov", "bp, 0x174"),
        (0x5868736, "mov", "eax, 2"), (0x58687d8, "mov", "eax, 1"),
        (0x58687dd, "cmp", "rdx, r14")]:
    check(ops[pc] == (mnemonic, args), pc)
calls = [0x5b302f8, 0x5b303ab]
for pc, skip, take in zip(calls, (0x5b303e2, 0x5b30413), (0x5b30305, 0x5b303b4)):
    check(ops[pc] == ("call", hex(s)) and ops[pc+5] == ("test", "al, 1"), pc)
    check(ops[pc+7] == ("je", hex(skip)) and ops[take] == ("mov", "rbx, rdx"), take)
print("context offsets", 0x7c0, 0x1330, "differences", diff)
register(s, name, "two iterator calls", [0x64e5b38, 0x5951270, 0x63f0a50],
         dict(caller=parent, calls=calls, source_sha256=sha(variant.encode()), control=diff))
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
