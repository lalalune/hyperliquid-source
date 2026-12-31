"""Check the epoch_values writers and both map entry destinations."""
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
shard = Path("research/byte-windows/staking-epoch-pretty.json")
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
    ident = f"node115-epoch-pretty-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="staking",
                         label=f"Pretty JSON field: {key}",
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


def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


base = here.parent / "RE-008-node115-staking-pretty-json-pair/harness"
vendor = Path("src/node-runtime/vendor").resolve()
funcs = {}
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e0b08] == 0x5c54800 and relative[0x64df520] in ends, "slots")
point = 0x64bcba8
start = ro + relative[point]
length, line, column = struct.unpack_from("<QII", elf, loc+point+8)
check(elf[start:start+length].endswith(b"serde_json/src/ser.rs") and (line, column) == (2022, 9), point)
tail = [0x5b56530, 0x64e0b08, 0x5963a10, point, 0x64df520]
for s, words, parent, site, value in (
    (0x5aeafe0, 9, 0x4d74af0, 0x4d74b94, 0x508f0a0),
    (0x5aeb300, 3, 0x4d746a0, 0x4d74743, 0x509d760),
):
    with tempfile.TemporaryDirectory(dir="work") as folder:
        p = Path(folder)
        shutil.copytree(base, p / "probe")
        src = p / "probe/src/main.rs"
        old = "pub struct ValidatorState { pub total_delegated: u64, pub delegator_to_epoch_delegation: HM<[u64; 4]> }"
        new = "pub struct ValidatorState { pub initial_round: u64, pub round_to_val: HM<[u64; N]> }".replace("; N", f"; {words}")
        check(old in src.read_text(), old)
        src.write_text(src.read_text().replace(old, new))
        triple = "x86_64-unknown-linux-gnu"
        flags = f"-Csave-temps --remap-path-prefix={vendor}/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
        subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                        "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
                        "--offline", "--locked", "--quiet", "--target", triple, "--manifest-path",
                        str(p / "probe/Cargo.toml"), "--", "-Clinker=true"], check=True,
                       env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p/"target").resolve())))
        objects = list((p/"target"/triple/"release/deps").glob("staking_json_pretty-*.staking_json_pretty.*.rcgu.o"))
        pool = dict(item for obj in objects for item in literals(obj))
        (name, (body, fields)), = [(k, v) for obj in objects for k, v in extract(obj, "ValidatorState").items()]
        keys = [pool[fields[i]["symbol"]] for i in (0, 2)]
        check(keys == [b"initial_round", b"round_to_val"], keys)
        check(fields[1]["symbol"] != fields[3]["symbol"], "distinct entries")
        name = stable(name)
        funcs[name] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
    ops = {i.address: i for p in (parent, s, 0x5068480) for i in decoder.disasm(data(p), p)}
    lea = ops[parent+81]
    check(lea.mnemonic == "lea" and lea.address+lea.size+lea.disp == 0x916a3e, parent)
    check(ops[parent+91].op_str == "edx, 0xc" and elf[ro+0x916a3e:ro+0x916a4a] == b"epoch_values", parent)
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), site)
    check(ops[s+77].op_str == "rcx, [rbx + 0x20]" and ops[s+132].op_str == "rcx, rbx", s)
    check(ops[0x50684cf].op_str == "0x54282a0", "integer")
    scale = {i.address-value: i.op_str for i in decoder.disasm(data(value), value)}
    if words == 9:
        check(scale[180] == "rsi, [rdx + rdx*4]" and scale[184] == "rsi, 4", "80-byte rows")
    else:
        check(scale[178] == "rdx, 5" and scale[185] == "rax, 5", "32-byte rows")
    expected = [0x93e9ee, 0x5068480, 0x93e9fb, value] + tail
    for address, key in zip(expected[::2], keys):
        check(elf[ro+address:ro+address+len(key)] == key, address)
    diff = compare(body, data(0x5b07650), fields)["non_relocation_difference_offsets"]
    check(diff == [94, 128], diff)
    register(s, name, f"epoch_values (row {(words+1)*8})", expected,
             dict(parent=parent, site=site, control=diff, value_words=words))
    print(hex(s), "initial_round round_to_val", words, diff)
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
