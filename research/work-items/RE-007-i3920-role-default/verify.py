"""Check the default TemplateRole variants and both callers."""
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
shard = Path("research/byte-windows/dex-registry-role-default.json")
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
    ident = f"node115-role-default-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange",
                         label=f"exchange Pretty JSON field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and key",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))



def literals(obj):
    raw = obj.read_bytes()
    offset, = struct.unpack_from("<Q", raw, 40)
    count, = struct.unpack_from("<H", raw, 60)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, offset+64*i) for i in range(count)]
    table, = [h for h in headers if h[1] == 2]
    names = headers[table[6]][4]
    for pos, kind, _, n, value, length in struct.iter_unpack("<IBBHQQ", raw[table[4]:table[4]+table[5]]):
        if kind % 16 == 1 and 0 < n < count and 0 < length < 32:
            start = headers[n][4]+value
            yield raw[names+pos:raw.index(0, names+pos)].decode(), raw[start:start+length]


def literal_sections(obj):
    raw = obj.read_bytes()
    for item in sections(raw):
        start = item["offset"]
        yield item["name"], raw[start:start+item["size"]]


ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
base = here.parent / "RE-007-node115-dex-registry-identity-batch-10/harness"
vendor = Path("src/global-constants/vendor/serde_json-1.0.152").resolve()
funcs = {}
keys = {0: b"Question", 2: b"StandaloneOutcome", 4: b"QuestionOutcome", 6: b"side_names",
        8: b"parent", 13: b"internal error: entered unreachable code"}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder) / "input/harness"
    shutil.copytree(base, p)
    for d in ("", "l", "b"):
        f = p / d / "Cargo.toml"
        src = f.read_text(encoding="utf-8").replace("node-runtime/vendor/serde_json", "global-constants/vendor/serde_json")
        f.write_text("".join(l+"\n" for l in src.replace("1.0.154", "1.0.152").splitlines() if "tikv" not in l), encoding="utf-8")
    role = (here.parent / "RE-010-dex-role/role.rs").read_text(encoding="utf-8")
    (p / "l/src/lib.rs").write_text("".join(l+"\n" for l in role.splitlines() if "rename_all" not in l), encoding="utf-8")
    f = p / "b/src/main.rs"
    allocator = (here.parent / "RE-006-i3915-tracker-writers/probe.rs").read_text(encoding="utf-8").split("fn main")[0]
    f.write_text(allocator + "fn main" + f.read_text(encoding="utf-8").split("fn main")[1], encoding="utf-8")
    shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
    triple = "x86_64-unknown-linux-gnu"
    flags = ("-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-import-instr-limit=100 "
             f"--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--config", "profile.release.package.alt_state_decode.codegen-units=24",
                    "-p", "alt_state_decode_bin", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p/"target").resolve())))
    objects = list((p/"target"/triple/"release/deps").glob("alt_state_decode_bin-*.alt_state_decode-*.*.rcgu.o"))
    objects = [o for o in objects if o.read_bytes()[:4] == b"\x7fELF"]
    (obj, name, (body, fields)), = [(o, k, v) for o in objects for k, v in extract(o, "TemplateRole").items()]
    pool = dict(literal_sections(obj))
    pool.update(literals(obj))
    for i, key in keys.items():
        check(pool[fields[i]["symbol"]] == key, key)
    def stable(label):
        # v0 backreferences count bytes from the end of _R. The pinned
        # records stripped crate IDs after a build with 11-digit IDs.
        if "_R" in label:
            origin = label.index("_R") + 2
            digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            changes = []

            def adjust(m):
                if m[1] is not None:
                    changes.append((m.end(), 11 - len(m[1])))
                    return "Cs_"
                n = 0
                for ch in m[2]:
                    n = 62*n + digits.index(ch)
                target = origin + n + 1
                check(origin <= target < m.start(), label)
                n += sum(delta for end, delta in changes if end <= target)
                out = digits[n % 62]
                while n >= 62:
                    n //= 62
                    out = digits[n % 62] + out
                check(len(out) == len(m[2]), "unexpected reference width")
                return "B" + out + "_"

            label = re.sub(r"Cs([a-zA-Z0-9]+)_|B([a-zA-Z0-9]+)_", adjust, label)
        label = re.sub(r"\.llvm\.[0-9]+$", "", label)
        return re.sub(r"Lanon\.[0-9a-f]{32}\.", "Lanon.", label)
    name = stable(name)
    funcs[name] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
for s, parent, expected in [
        (0x4490a70, 0x4490790,
         [0x4596a8, 0x46708b0, 0x7d1df1, 0x43ce100, 0x7d1e02, 0x43ce100, 0x7d1d9a, 0x4656e30,
          0x7d0af0, 0x4647370, 0x45016b0, 0x43bd910, 0x43bd910, 0x7d247d, 0x648de40, 0x64df730]),
        (0x547cd90, 0x547c280,
         [0x4596a8, 0x50a3510, 0x9299bc, 0x543ce40, 0x9299cd, 0x543ce40, 0x9299ac, 0x5083b30,
          0x9299b6, 0x506d010, 0x567b170, 0x5963a10, 0x5963a10, 0x928c8c, 0x64ab868, 0x64df730])]:
    for i, key in keys.items():
        pos = ro + expected[i]
        check(elf[pos:pos+len(key)] == key, pos)
    ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
    lea, call = ops[parent+81], ops[parent+164]
    check(elf[ro+lea.address+lea.size+lea.disp] == ord("r"), parent)
    check(call.mnemonic == "call" and call.op_str == hex(s), parent)
    point = expected[14]
    start = ro + relative[point]
    length, line, column = struct.unpack_from("<QII", elf, loc+point+8)
    check(elf[start:start+length].endswith(b"serde_json/src/ser.rs") and (line, column) == (747, 42), point)
    check(relative[expected[15]] == 0x1680e60, s)
    diff = compare(body, data(0x44be0a0), fields)["non_relocation_difference_offsets"]
    check(diff == [255], diff)
    register(s, name, "TemplateRole side_names", expected, dict(parent=parent, site=call.address, control=diff))
    print(hex(s), hex(parent), diff)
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
