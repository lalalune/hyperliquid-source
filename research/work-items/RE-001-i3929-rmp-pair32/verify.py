"""Check the four 32-byte pair writers against their 16-byte neighbor."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x52f0a10 0x5a0b0a0 0x93a162', '0x52f4110 0x4d7b600 0x915f84', '0x52f4ac0 0x5915b40 0x937ad8', '0x52fcd20 0x5915330 0x937ad8', 'registered 4 1992 1903 1880']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-pair32.json")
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
    ident = f"node115-rmp-pair32-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"MessagePack pair: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, parent, row stride and diagnostic",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


manifest = """
[workspace]
members=["lib","app","g2"]
resolver="2"
[profile.release]
opt-level=3
lto="thin"
overflow-checks=true
codegen-units=16
[patch.crates-io]
autocfg={path="../../src/node-runtime/vendor/autocfg-1.5.1"}
byteorder={path="../../src/node-runtime/vendor/byteorder-1.5.0"}
num-traits={path="../../src/node-runtime/vendor/num-traits-0.2.19"}
proc-macro2={path="../../src/node-runtime/vendor/proc-macro2-1.0.107"}
quote={path="../../src/node-runtime/vendor/quote-1.0.47"}
rmp={path="rmp"}
rmp-serde={path="codec"}
serde={path="../../src/node-runtime/vendor/serde-1.0.229"}
serde_core={path="../../src/node-runtime/vendor/serde_core-1.0.229"}
serde_derive={path="../../src/node-runtime/vendor/serde_derive-1.0.229"}
syn={path="../../src/node-runtime/vendor/syn-3.0.10"}
unicode-ident={path="../../src/node-runtime/vendor/unicode-ident-1.0.27"}
"""
base = here.parent / "RE-002-node115-p19-l1map-rmp-encoders/harness"
funcs = {}
models = []
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    for crate in ("g2", "lib", "app"):
        shutil.copytree(base / crate, p / crate)
    app = p / "app/Cargo.toml"
    app.write_text(app.read_text().split("[dependencies.tikv")[0] +
                   '[dependencies.p19_g2]\npath="../g2"\n')
    (p / "app/src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    shutil.copytree("src/node-runtime/vendor/rmp-0.8.15", p / "rmp")
    shutil.copytree("src/node-runtime/vendor/rmp-serde-1.3.0", p / "codec")
    codec = p / "codec/src/encode.rs"
    writer = codec.read_text().split("#[repr(transparent)]\nstruct FallibleWriter")[1]
    codec.write_text(codec.read_text().replace("    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>",
                                              "    #[inline(never)] fn serialize_newtype_struct<T: ?Sized + serde::Serialize>"))
    rmp = p / "rmp/src/encode/mod.rs"
    rmp.write_text(rmp.read_text().replace("pub fn write_array_len<", "#[inline] pub fn write_array_len<"))
    source = p / "lib/src/lib.rs"
    src = source.read_text().replace("pub buy: u64,", "pub buy: u64,\n    #[serde(skip)] pub other: [u64;2],")
    src = src.replace("let _ = std::hint::black_box(rmp_serde::to_vec(v));",
                      "let mut buf = FallibleWriter(Vec::new()); let _ = std::hint::black_box(v.serialize(&mut rmp_serde::Serializer::new(&mut buf)));")
    src = src.replace("rmp_serde::to_vec_named(v)", "v.serialize(&mut rmp_serde::Serializer::new(&mut buf).with_struct_map())")
    source.write_text(src + "\nuse std::io::Write;\n#[repr(transparent)]\nstruct FallibleWriter" +
                      writer.replace("#[inline]", "#[inline(always)]"))
    group = p / "g2/src/lib.rs"
    group.write_text(group.read_text().replace("    go!(", "    ser_all(&std::hint::black_box(SideMap(Default::default())));\n    gop!("))
    (p / "Cargo.toml").write_text(manifest)
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "p19_app", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Cllvm-args=-inline-threshold=240", "-Cllvm-args=-inlinehint-threshold=275",
                    "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("p19_app-*.p19_g2-*.rcgu.o"):
        for k, (body, fields) in extract(obj, "serialize_newtype_struct").items():
            if len(body) != 498:
                continue
            def stable(label):
                label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
                label = re.sub(r"\.llvm\.[0-9]+$", "", label)
                return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)
            check([f["offset"] for f in fields] == [93, 206, 234, 286, 313, 396, 484], k)
            check(fields[1]["symbol"] == fields[2]["symbol"], k)
            models.append((stable(k), body, [dict(f, symbol=stable(f["symbol"])) for f in fields]))
check(len(models) == 2 and models[0] == models[1], "writer configurations")
name, body, fields = models[0]
funcs[name] = body, fields
check(compare(body, data(0x52fc590), fields)["non_relocation_difference_offsets"] == [223], "16-byte control")
for s, parent, site, child, text in [
        (0x52f0a10, 0x5a09b00, 0x5a09da2, 0x5a0b0a0, 0x93a162),
        (0x52f4110, 0x4d7aa20, 0x4d7aad2, 0x4d7b600, 0x915f84),
        (0x52f4ac0, 0x5913e10, 0x5913ebf, 0x5915b40, 0x937ad8),
        (0x52fcd20, 0x5914e80, 0x5914f2f, 0x5915330, 0x937ad8)]:
    ops = {i.address: (i.mnemonic, i.op_str) for p in (parent, s) for i in decoder.disasm(data(p), p)}
    check(ops[site] == ("call", hex(s)) and ops[s+220] == ("add", "r15, 0x20"), s)
    check(ops[s+205] == ops[s+233] == ("call", hex(child)) and child in ends, child)
    ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"] + text
    check(elf[ro:ro+21] == b"expected i8 and bytes", text)
    expected = [0x57ceba0, child, child, 0x5324f50, text, 0x5963650, 0x5963a10]
    register(s, name, hex(child), expected, dict(parent=parent, call=site, stride=32, control=[223]))
    print(hex(s), hex(child), hex(text))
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
