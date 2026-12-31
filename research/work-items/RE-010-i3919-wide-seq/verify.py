"""Verify wide MessagePack sequence readers across six callers."""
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
shard = Path("research/byte-windows/exchange-wide-seq.json")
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
    ident = f"node115-wide-seq-{s:x}"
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
                         label=f"MessagePack next_element for {key} layout",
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
        if name == "serde_core":
            path = dest / "src/de/mod.rs"
            text = path.read_text()
            old = "    #[inline]\n    fn next_element<T>"
            check(text.count(old) == 2, old)
            path.write_text(text.replace(old, old.replace("inline", "inline(never)"), 1))
        if name == "rmp-serde":
            path = dest / "src/decode.rs"
            text = path.read_text()
            target = "    fn any_inner<V: Visitor"
            check(text.count(target) == 1, target)
            text = text.replace(target, "    #[inline(never)]\n" + target)
            start = text.index(" for SeqAccess<'a, R, C> {")
            old = "    #[inline]\n    fn next_element_seed<T>"
            check(old in text[start:], old)
            path.write_text(text[:start] + text[start:].replace(old, old.replace("inline", "inline(always)"), 1))
    with (project / "Cargo.toml").open("a") as f:
        f.write("\n" + "\n".join(patches) + "\n")
    lock = project / "Cargo.lock"
    shutil.copyfile(here / "Cargo.lock", lock)
    triple = "x86_64-unknown-linux-gnu"
    (app / "src/lib.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "-p", "app", "--target", triple,
                    "--locked", "--offline", "--release", "-j4", "--quiet",
                    "--manifest-path", project / "Cargo.toml", "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps -Ccodegen-units=17 --cap-lints=allow"), check=True)
    funcs = {}
    for obj in (out / "target" / triple / "release/deps").glob("app-*.app.*.rcgu.o"):
        funcs.update(extract(obj, "next_element"))
    return funcs


with tempfile.TemporaryDirectory() as tmp:
    funcs = compile_fields(Path(tmp))
by_width = {}
for name, (body, rel) in funcs.items():
    if len(body) not in (159, 174) or len(rel) != 2:
        continue
    check("any_inner" in rel[0]["symbol"] and rel[1]["symbol"] == "memcpy", name)
    check([x["kind"] for x in rel] == [4, 9], name)
    size, = [i.operands[1].imm for i in decoder.disasm(body, 0) if i.op_str.startswith("edx, 0x")]
    check(size not in by_width, size)
    stable = re.sub(r"17h[0-9a-f]{16}E$", "E", name) + f" copy={size}"
    by_width[size] = stable
normalized = {}
for name, (body, rel) in funcs.items():
    if len(body) not in (159, 174) or len(rel) != 2:
        continue
    size, = [i.operands[1].imm for i in decoder.disasm(body, 0) if i.op_str.startswith("edx, 0x")]
    normalized[by_width[size]] = (body, [dict(x, symbol=re.sub(r"17h[0-9a-f]{16}E$", "E", x["symbol"]))
                                          for x in rel])
funcs = normalized
check(sorted(by_width) == [144, 208, 296, 448, 824, 2960], "sizes")
slot = 0x64df508
dyn = sec[".rela.dyn"]
info, = [i for a, i, add in struct.iter_unpack("<QQq", elf[dyn["offset"]:dyn["offset"]+dyn["size"]]) if a == slot]
sym = sec[".dynsym"]["offset"] + (info >> 32)*24
string = sec[".dynstr"]["offset"] + struct.unpack_from("<I", elf, sym)[0]
check(info & 0xffffffff == 6 and elf[string:string+7] == b"memcpy\0", "copy import")
sites = [
    (0x199ce60, 0x19a1bd9, 0x18b86a0, 0x1c062b0, 144),
    (0x199ce60, 0x19a1d3a, 0x18b8740, 0x1a72dd0, 208),
    (0x199ce60, 0x199ec78, 0x18ba0c0, 0x19c7de0, 448),
    (0x199ce60, 0x199eeea, 0x18bc270, 0x19123b0, 824),
    (0x199ce60, 0x19a1ade, 0x18bc420, 0x19d7f20, 144),
    (0x1ac8460, 0x1acc65e, 0x18bd1f0, 0x1b1c130, 296),
    (0x199ce60, 0x19a0002, 0x18bd9b0, 0x18d0d90, 2960),
    (0x332c430, 0x333060e, 0x3042a30, 0x3309630, 296),
    (0x32caf70, 0x32cfce9, 0x30432a0, 0x33b2a30, 144),
    (0x32caf70, 0x32ccffa, 0x30436a0, 0x31db850, 824),
    (0x32caf70, 0x32cfe4a, 0x3044330, 0x31050e0, 208),
    (0x32caf70, 0x32ce112, 0x3044460, 0x33b8530, 2960),
    (0x32caf70, 0x32cfbee, 0x30453a0, 0x32fd620, 144),
    (0x32caf70, 0x32ccd88, 0x3045b30, 0x30f5f90, 448),
    (0x49da420, 0x49dd5c2, 0x488d470, 0x4bf7ee0, 2960),
    (0x49da420, 0x49dc238, 0x488e0b0, 0x4c1a1e0, 448),
    (0x49da420, 0x49df199, 0x488ea90, 0x49dfdd0, 144),
    (0x49abeb0, 0x49b00ae, 0x488f480, 0x495bae0, 296),
    (0x49da420, 0x49df2fa, 0x488f5c0, 0x490d9b0, 208),
    (0x49da420, 0x49df09e, 0x4890820, 0x4a760c0, 144),
    (0x49da420, 0x49dc4aa, 0x4890ee0, 0x49e3700, 824),
]
for parent in sorted({r[0] for r in sites}):
    calls = [r[1:] for r in sites if r[0] == parent]
    ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
    out, seq = {0x1ac8460: (0x610, 0xf0), 0x332c430: (0x600, 0xe8),
                0x49abeb0: (0x610, 0xf0)}.get(parent, (0x1098, 0x50))
    for pc, s, dest, size in calls:
        arg = pc - (5 if seq == 0x50 else 8)
        check(ops[arg-8] == ("lea", f"rdi, [rsp + {out:#x}]"), pc)
        check(ops[arg] == ("lea", f"rsi, [rsp + {seq:#x}]"), pc)
        check(ops[pc] == ("call", hex(s)) and dest in ends, pc)
        name = by_width[size]
        dst = data(s)
        for wrong, other in by_width.items():
            if wrong == size:
                continue
            b, r = funcs[other]
            check(len(b) != len(dst) or not compare(b, dst, r)["relocation_qualified"], wrong)
        register(s, name, f"{size} copied bytes", [dest, slot], dict(parent=parent, call=pc, width=size))
    print(hex(parent), sorted(r[-1] for r in calls))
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
