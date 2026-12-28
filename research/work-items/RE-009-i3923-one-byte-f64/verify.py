"""Check one-byte field names and both f64 dispatches."""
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
shard = Path("research/byte-windows/abci-one-byte-f64.json")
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
    ident = f"node115-one-byte-f64-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"], key)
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
    selected.append(dict(id=ident, target="node115", component="abci", dependency="vendored-crates",
                         label=f"BookFlags required f64 field serializer with one-byte keys",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked keys and destinations",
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
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("tikv-jemallocator='=0.6.0'", "")
                        + "\n[lib]\ncrate-type=['staticlib']\n", encoding="utf-8")
    patches = ["[patch.crates-io]"]
    for package in tomllib.loads((base / "Cargo.lock").read_text(encoding="utf-8"))["package"]:
        name = package["name"]
        if name in ("app", "fu", "cc", "libc", "shlex", "find-msvc-tools") or name.startswith("tikv-"):
            continue
        folder = name + "-" + package["version"]
        src = next(v / folder for v in vendors if (v / folder).is_dir())
        dest = out / folder
        shutil.copytree(src, dest)
        patches.append(f'{name} = {{ path = "../{folder}" }}')
        if name in ("rmp", "rmp-serde"):
            file, tag, hint = (
                ("dec.rs", "pub fn write_f64<W: RmpWrite>", "#[inline(always)]")
                if name == "rmp" else
                ("", "    fn serialize_f64(self, v: f64)", "    #[inline(never)]"))
            path = dest / "src" / ("encode/" + file if file else "encode.rs")
            code = path.read_text(encoding="utf-8")
            check(code.count(tag) == 1, tag)
            path.write_text(code.replace(tag, hint + "\n" + tag), encoding="utf-8")
    with (project / "Cargo.toml").open("a") as f:
        f.write("\n" + "\n".join(patches) + "\n")
    lock = project / "Cargo.lock"
    shutil.copyfile(here / "Cargo.lock", lock)
    triple = "x86_64-unknown-linux-gnu"
    for suffix in ("", "xx"):
        code = (here / "probe.rs").read_text(encoding="utf-8")
        (app / "src/lib.rs").write_text(re.sub(r"(\w+): f64,", r"\1" + suffix + ": f64,", code), encoding="utf-8")
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "-p", "app", "--target", triple,
                        "--locked", "--offline", "--release", "-j4", "--quiet",
                        "--manifest-path", project / "Cargo.toml", "--target-dir", out / "target"],
                       env=dict(os.environ, RUSTFLAGS="-Csave-temps --cap-lints=allow"), check=True)
        funcs = {}
        for obj in (out / "target" / triple / "release/deps").glob("app-*.app.*.rcgu.o"):
            funcs.update(extract(obj, "serialize_field"))
        yield {k: v for k, v in funcs.items() if len(v[0]) == 95 and "rmp_serde" in k}


with tempfile.TemporaryDirectory() as tmp:
    funcs, control = compile_fields(Path(tmp))
s = 0x37bc3e0
name, = funcs
other, = control
body, rel = funcs[name]
bad, refs = control[other]
edges = [0x4199450, 0x41c6110, 0x4199450]
for fields in (rel, refs):
    check([(r["offset"], r["kind"]) for r in fields] == [(6, 4), (40, 4), (69, 4)], fields)
    syms = [r["symbol"] for r in fields]
    check(syms[0] == syms[2] and "serialize_f64" in syms[0] and "write_str" in syms[1], syms)
check(compare(bad, data(s), refs)["non_relocation_difference_offsets"] == [18], "length")
check(body[18] == 1 and bad[18] == 3, "immediates")
check(compare(bad, data(0x3d336f0), refs)["relocation_qualified"]
      and slots(data(0x3d336f0), 0x3d336f0, refs) == edges, "three-byte sibling")
caller = 0x3699a90
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
ro = sec[".rodata"]
for pc, key, offset in [(0x3699dac, b"p", 0x130), (0x3699dd4, b"n", 0x138)]:
    check(ops[pc].mnemonic == "call" and ops[pc].op_str == hex(s), hex(pc))
    load = ops[pc-24]
    check(load.mnemonic == "movsd" and load.op_str == f"xmm0, qword ptr [r13 + {hex(offset)}]", "value")
    lea = ops[pc-15]
    check(lea.mnemonic == "lea" and lea.op_str.startswith("rdx, [rip"), "key pointer")
    addr = lea.address + lea.size + lea.disp
    check(ro["address"] <= addr < ro["address"] + ro["size"], "rodata")
    pos = ro["offset"] + addr - ro["address"]
    check(elf[pos:pos+1] == key, "key byte")
    print(hex(pc), key.decode(), hex(addr), hex(offset))
for addr in (caller, *edges):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), hex(addr))
print("one vs three bytes at +18")
# Cargo path dependency hashes vary with the temporary build root.
# Retain the verified mangled paths and every numeric relocation field.
def stable(symbol):
    return re.sub(r"17h[0-9a-f]{16}E$", "E", symbol)


name = stable(name)
funcs = {name: (body, [dict(r, symbol=stable(r["symbol"])) for r in rel])}
register(s, name, "one-byte field", edges, dict(caller=caller, calls=[0x3699dac, 0x3699dd4]))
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
