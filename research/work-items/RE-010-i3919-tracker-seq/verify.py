"""Check paired tracker sequence readers at three exchange callers."""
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
shard = Path("research/byte-windows/exchange-tracker-seq.json")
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
    ident = f"node115-tracker-seq-{s:x}"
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
    for swap in (False, True):
        code = (here / "probe.rs").read_text()
        if swap:
            code = code.replace("a: Map,", "a: Vec<u64>,").replace("a: Vec<u64>,", "a: Map,", 1)
        (app / "src/lib.rs").write_text(code)
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "-p", "app", "--target", triple,
                        "--locked", "--offline", "--release", "-j4", "--quiet",
                        "--manifest-path", project / "Cargo.toml", "--target-dir", out / "target"],
                       env=dict(os.environ, RUSTFLAGS="-Csave-temps -Ccodegen-units=17 --cap-lints=allow"), check=True)
        funcs = {}
        for obj in sorted((out / "target" / triple / "release/deps").glob("app-*.app.*.rcgu.o")):
            funcs.update(extract(obj, "next_element"))
        selected_funcs = {}
        for name, (body, rel) in funcs.items():
            if len(body) in (153, 162) and len(rel) == 1 and rel[0]["offset"] == 43:
                check("SeqAccess12next_element" in name and "any_inner" in rel[0]["symbol"], name)
                check(rel[0]["kind"] == 4 and len(body) not in selected_funcs, rel)
                selected_funcs[len(body)] = (name, body, rel)
        check(set(selected_funcs) == {153, 162}, selected_funcs.keys())
        yield selected_funcs


with tempfile.TemporaryDirectory() as tmp:
    normal, control = compile_fields(Path(tmp))
funcs = {}
for length, label, tag in [(162, "TwapTracker", 0), (153, "ValidatorL1VoteTracker", 1)]:
    name, body, rel = normal[length]
    _, bad, refs = control[length]
    check(compare(bad, body, refs)["non_relocation_difference_offsets"] == [12], "control")
    check(body[12] == tag and bad[12] == 1 - tag, tag)
    stable = re.sub(r"17h[0-9a-f]{16}E$", "E", name)
    callee = re.sub(r"17h[0-9a-f]{16}E$", "E", rel[0]["symbol"])
    funcs[stable] = (body, [dict(rel[0], symbol=callee)])
    for parent, long, short in [
        (0x199ce60, (0x199f25f, 0x18bb480, 0x1909810), (0x19a07e3, 0x18bbd90, 0x1b8fc60)),
        (0x32caf70, (0x32cd36f, 0x3043400, 0x3235f10), (0x32ce8f3, 0x3041030, 0x30bf1b0)),
        (0x49da420, (0x49dc81f, 0x488c0d0, 0x48d49d0), (0x49ddda3, 0x488fa80, 0x4985220)),
    ]:
        pc, s, dest = long if length == 162 else short
        ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
        check(ops[pc-13] == ("lea", "rdi, [rsp + 0x1098]"), "result")
        check(ops[pc-5] == ("lea", "rsi, [rsp + 0x50]"), "sequence")
        check(ops[pc] == ("call", hex(s)), hex(pc))
        check(any(w["start"] == dest and w["end"] == ends[dest] and label in w["label"]
                  for w in windows), hex(dest))
        print(hex(pc), hex(s), hex(dest), label, tag)
        register(s, stable, label, [dest], dict(parent=parent, call=pc, tag=tag))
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
