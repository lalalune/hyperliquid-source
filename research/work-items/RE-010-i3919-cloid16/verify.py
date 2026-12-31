"""Verify both optional client order ID sites and their hex input width."""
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/exchange-cloid16.json")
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
    ident = f"node115-cloid16-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="vendored-crates",
                         label=f"Optional client order ID field in a fallible MessagePack sink",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


base = here.parent / "RE-009-node115-abci-rmp-f64-serialize-field/probe"
vendors = [Path("src") / d / "vendor" for d in (
    "node115-base", "node115-l1-block-number-precompile", "node115-db", "node-runtime")]


def compile_fields(out):
    project = out / "probe"
    shutil.copytree(base, project, ignore=shutil.ignore_patterns("target"))
    app = project / "app"
    (app / "src/main.rs").unlink()
    manifest = app / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("tikv-jemallocator='=0.6.0'", "")
                        + "\n[dependencies.rmp-serde]\nversion='=1.3.0'\n[lib]\ncrate-type=['staticlib']\n")
    patches = ["[patch.crates-io]"]
    for package in tomllib.loads((base / "Cargo.lock").read_text())["package"]:
        name = package["name"]
        if name in ("app", "fu", "cc", "libc", "shlex", "find-msvc-tools") or name.startswith("tikv-"):
            continue
        folder = name + "-" + package["version"]
        src = next(v / folder for v in vendors if (v / folder).is_dir())
        dest = out / folder
        shutil.copytree(src, dest)
        patches.append(f'{name} = {{ path = "../{folder}" }}')
    with (project / "Cargo.toml").open("a") as f:
        f.write("\n" + "\n".join(patches) + "\n")
    lock = project / "Cargo.lock"
    shutil.copyfile(here / "Cargo.lock", lock)
    triple = "x86_64-unknown-linux-gnu"
    for width in (16, 15):
        code = (here / "probe.rs").read_text().replace("[u8; 16]", f"[u8; {width}]")
        (app / "src/lib.rs").write_text(code)
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "-p", "app", "--target", triple,
                        "--locked", "--offline", "--release", "-j4", "--quiet",
                        "--manifest-path", project / "Cargo.toml", "--target-dir", out / "target"],
                       env=dict(os.environ, RUSTFLAGS="-Csave-temps --cap-lints=allow"), check=True)
        fields = {}
        for obj in (out / "target" / triple / "release/deps").glob("app-*.app.*.rcgu.o"):
            for key, (body, rel) in extract(obj, "serialize_field").items():
                if "SerializeStructVariant" in key and len(body) == 344:
                    fields[key] = body, rel
        (item,) = fields.items()
        yield item


with tempfile.TemporaryDirectory() as tmp:
    (name, (body, rel)), (_, (short, refs)) = compile_fields(Path(tmp))
s = 0x526ebb0
parent = 0x5188f20
ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
ro = sec[".rodata"]
for pc in (0x5189223, 0x51892c8):
    check(ops[pc].mnemonic == "call" and ops[pc].op_str == hex(s), hex(pc))
    check(ops[pc-3].mnemonic == "mov" and ops[pc-3].op_str == "r8, r14", "reference")
    check(ops[pc-8].mnemonic == "mov" and ops[pc-8].op_str == "ecx, 5", "length")
    lea = ops[pc-25]
    check(lea.mnemonic == "lea" and lea.op_str.startswith("rdx, [rip"), "key")
    addr = lea.address + lea.size + lea.disp
    start = ro["offset"] + addr - ro["address"]
    check(elf[start:start+5] == b"cloid", hex(addr))
    print(hex(pc), "cloid", hex(addr))
for rows in (rel, refs):
    check([(r["offset"], r["kind"]) for r in rows] == [
        (47, 4), (106, 9), (117, 4), (249, 4), (331, 4)], rows)
    syms = [r["symbol"] for r in rows]
    check(syms[0] == syms[2] and "write_str" in syms[0] and syms[1] == "to_hex_raw", syms)
    check("finish_grow" in syms[3] and "do_reserve_and_handle" in syms[4], syms)
check(compare(short, data(s), refs)["non_relocation_difference_offsets"] == [94], "short")
check(body[94] == 16 and short[94] == 15, "width")
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
write, fmt = 0x57cf860, 0x64e4d08
check(relative[fmt] == 0x2eabb50, "hex slot")
for addr in (parent, write, relative[fmt], 0x5963650, 0x5963a10):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), hex(addr))


def stable(symbol):
    return re.sub(r"17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$", "E", symbol)


name = stable(name)
funcs = {name: (body, [dict(r, symbol=stable(r["symbol"])) for r in rel])}
print("16 vs 15 at +94 with 34-byte output")
register(s, name, "optional cloid", [write, fmt, write, 0x5963650, 0x5963a10],
         dict(parent=parent, calls=[0x5189223, 0x51892c8], formatter=relative[fmt]))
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
