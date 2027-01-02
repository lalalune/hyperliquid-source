"""Check the data wrapper and its same-build MessagePack byte writer."""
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
shard = Path("research/byte-windows/action-wire-data-wrapper.json")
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
    rows = []
    for i in decoder.disasm(body, 0):
        if i.mnemonic.startswith("j") and i.mnemonic != "jmp":
            if not i.operands:
                raise ValueError("conditional jump without operand at %#x" % i.address)
            rows.append((i.address, i.mnemonic, i.operands[0].imm))
    return rows
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-data-wrapper-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="action-wire", dependency="vendored-crates",
                         label=f"MessagePack byte writer: {key}",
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
    shutil.copyfile(here / "probe.rs", app / "src/lib.rs")
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "-p", "app", "--target", triple,
                    "--locked", "--offline", "--release", "-j4", "--quiet",
                    "--manifest-path", project / "Cargo.toml", "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps --cap-lints=allow"), check=True)
    funcs = {}
    literals = {}
    for obj in (out / "target" / triple / "release/deps").glob("app-*.app.*.rcgu.o"):
        funcs.update(extract(obj, "data_field|serialize_newtype_struct"))
        raw = obj.read_bytes()
        tables = sections(raw)
        for section in tables:
            if section["name"].startswith(".rodata.") and section["size"] in (4, 11, 14):
                at = section["offset"]
                literals.setdefault(section["name"], set()).add(raw[at:at+section["size"]])
        sym = next(row for row in tables if row["name"] == ".symtab")
        strings = next(row for row in tables if row["name"] == ".strtab")
        for pos in range(sym["offset"], sym["offset"] + sym["size"], 24):
            ix, _, _, sh, off, size = struct.unpack_from("<IBBHQQ", raw, pos)
            if not sh or sh >= len(tables) or size not in (4, 11, 14):
                continue
            start = strings["offset"] + ix
            name = raw[start:raw.index(0, start)].decode()
            at = tables[sh]["offset"] + off
            literals.setdefault(name, set()).add(raw[at:at+size])
    return funcs, literals


with tempfile.TemporaryDirectory() as tmp:
    raw_funcs, literals = compile_fields(Path(tmp))
outer, = [k for k in raw_funcs if "data_field" in k]
body, rel = raw_funcs[outer]
inner = rel[3]["symbol"]
child, refs = raw_funcs[inner]
check("serialize_newtype_struct" in inner, inner)
check([(r["offset"], r["kind"]) for r in rel] == [(17, 2), (39, 4), (58, 2), (76, 4)], rel)
check([(r["offset"], r["kind"]) for r in refs] == [
    (75, 4), (96, 4), (160, 4), (220, 9), (240, 4), (263, 9), (287, 2), (336, 9), (344, 4)], refs)
syms = [r["symbol"] for r in refs]
check("write_str" in syms[1] and rel[1]["symbol"] == syms[1] and "write_bin" in syms[2], syms)
check(syms[0] == syms[4] and "as_text" in syms[0], syms)
check(syms[3] == syms[5] == syms[7] == "_rjem_sdallocx" and syms[8] == "_Unwind_Resume", syms)
ro = sec[".rodata"]
labels = {}
for row, addr, literal in [(rel[0], 0x45a158, b"data"), (rel[2], 0x5f174d, b"Unvalidated"),
                           (refs[6], 0x5e90a1, b"expected tuple")]:
    check(literals.get(row["symbol"]) == {literal}, (row, literals.get(row["symbol"])))
    pos = ro["offset"] + addr - ro["address"]
    check(elf[pos:pos+len(literal)] == literal, hex(addr))
    labels[row["symbol"]] = "literal:" + literal.decode()
    print(hex(addr), literal.decode())
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(0x240eef0), 0x240eef0)}
check(ops[0x240f20b] == ("lea", "rdx, [r12 + 0x60]"), "data argument")
check(ops[0x240f218] == ("call", "0x24580c0"), "data call")
check(ops[0x240f21d] == ("cmp", "qword ptr [rsp + 8], r15"), "result")
for addr in (0x240eef0, 0x25e8750, 0x25e8220, 0x2a315b0):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), hex(addr))


def stable(symbol):
    return labels.get(symbol, re.sub(r"17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$", "E", symbol))


funcs = {stable(k): (b, [dict(r, symbol=stable(r["symbol"])) for r in rr])
         for k, (b, rr) in raw_funcs.items() if k in (outer, inner)}
register(0x24580c0, stable(outer), "data field", [0x45a158, 0x25e8750, 0x5f174d, 0x226b6b0],
         dict(caller=0x240eef0, call=0x240f218))
register(0x226b6b0, stable(inner), "wrapped bytes", [
    0x2a315b0, 0x25e8750, 0x25e8220, 0x64df4a0, 0x2a315b0, 0x64df4a0, 0x5e90a1, 0x64df4a0, 0x63f0a50],
    dict(tail=0x245810b))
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
