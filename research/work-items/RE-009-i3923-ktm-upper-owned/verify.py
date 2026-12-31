"""Check the owned ktm row writer."""
import csv
import os
import re
import shutil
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/risk-ktm-upper-owned.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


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
    ident = f"node115-ktm-upper-owned-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="risk",
                         label=f"ktm row: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, parent, outer and inner keys",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


base = here.parent / "RE-009-i3923-risk-oracle-ror-vmb-owned-115/probe"
maps = here.parent / "RE-009-i3923-risk-oracle-ror-vmb-115/probe/base_l1map"
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder) / "input/probe"
    shutil.copytree(base, p)
    shutil.copytree(maps, p / "base_l1map")
    for rel, old, new in (
            ("base_l1map/Cargo.toml", "1.0.228", "1.0.229"),
            ("Cargo.toml", "[dependencies]", '[dependencies]\nbase_l1map = { path = "base_l1map" }'),
            ("src/lib.rs", "pub v: ExtHybridMap", "pub v: base_l1map::L1Map"),
            ("src/main.rs", "{ v: ror_vmb_owned::ExtHybridMap::Deque", "{ v: base_l1map::L1Map::Small")):
        f = p / rel
        check(old in f.read_text(), rel)
        f.write_text(f.read_text().replace(old, new))
    shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "ror_vmb_owned", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("ror_vmb_owned-*.ror_vmb_owned*.rcgu.o"):
        if obj.read_bytes()[:4] != b"\x7fELF":
            continue
        for k, (body, fields) in extract(obj, "VmbRecord").items():
            if len(body) != 930:
                continue
            check("BucketGuard" in fields[2]["symbol"], k)
            check(all("do_reserve_and_handle" in f["symbol"] for f in fields[3:]), k)
            funcs[stable(k)] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
(name,) = funcs
body, fields = funcs[name]
s = 0x5a02f70
expected = [0x52e64d0, 0x57cfd20, 0x5616e10] + [0x5963a10]*8
ops = {i.address: i for p in (0x50bba10, 0x528e010, 0x5315f60, s) for i in decoder.disasm(data(p), p)}
lea = ops[0x50bba97]
addr = lea.address+lea.size+lea.disp
check(elf[addr:addr+9] == b"ktmutlroc", addr)
chain = [(0x50bbb78, 0x528e010), (0x528e26e, 0x5315f60), (0x5316098, s)]
for call, dest in chain:
    check(ops[call].mnemonic == "call" and ops[call].op_str == hex(dest), call)
for addr, key in zip((0x5a02fda, 0x5a030fb, 0x5a0319e), b"vmb"):
    check(ops[addr].mnemonic == "mov" and ops[addr].operands[-1].imm == key, addr)
check(ops[0x528e3e0].op_str == "0x5a03630", "borrowed sibling")
check(slots(data(0x3672db0), 0x3672db0, fields) == [0x4159110, 0x3d51450, 0x4229cc0] + [0x43bd910]*8, "lower")
check(all(d in ends for d in expected), s)
diff = compare(body, data(0x2d214b0), fields)["non_relocation_difference_offsets"]
check(diff == [71, 72], diff)
register(s, name, "upper owned v m b", expected, dict(chain=chain, control=diff))
print(hex(s), "v m b", diff)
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
