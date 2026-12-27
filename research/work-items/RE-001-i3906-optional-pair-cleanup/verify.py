"""Rebuild a nested optional pair drop and verify its ten caller paths."""
import csv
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

EXPECTED_OFFLINE_LOG_EXACT = ['cow 89 []', 'tuple 89 [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 25, 56, 65]', "0x22d02d0 0x20b070 ['0x22d0c36', '0x22d0b77']", "0x22d3e70 0x20b4bc ['0x22d47d6', '0x22d4717']", "0x22d4840 0x20b56c ['0x22d51a6', '0x22d50e7']", "0x22d5210 0x20b61c ['0x22d5b76', '0x22d5ab7']", "0x22d6660 0x20b78c ['0x22d6fc6', '0x22d6f07']", 'registered 1 89 81 81']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-optional-pair-cleanup.json")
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
            if i.mnemonic.startswith("j") and i.operands[0].type == capstone.CS_OP_IMM]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-optional-pair-cleanup-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Nested optional pair drop, layout model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(buffer="Option<Vec<u8>>", pair="Pair<Buffer, Option<Either>>"):
    source = (here / "probe.rs").read_text()
    check(source.count("Option<Vec<u8>>") == source.count("Pair<Buffer, Option<Either>>") == 1, "template")
    source = source.replace("Option<Vec<u8>>", buffer).replace("Pair<Buffer, Option<Either>>", pair)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Cpasses=argpromotion", "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"],
                       check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        result = extract(obj, "drop_in_place|retain")
        name = result["retain"][1][0]["symbol"].removeprefix(".text.")
        check("drop_in_place" in name, name)
        return name, result[name]


def landing_pads(address):
    p = address

    def read():
        nonlocal p
        v = 0
        for bits in range(0, 64, 7):
            c = elf[p]
            p += 1
            v |= (c & 127) << bits
            if c < 128:
                return v
        raise ValueError("ULEB128")

    check(elf[p:p+2] == b"\xff\x9b", address)
    p += 2
    read()
    check(elf[p] == 1, p)
    p += 1
    size = read()
    end = p + size
    rows = []
    while p < end:
        row = [read() for _ in range(4)]
        if row[2] in (2203, 2400):
            rows.append(row)
    check(p == end and rows == [[905, 9, 2400, 0], [2022, 16, 2203, 0]], address)
    return rows


s = 0x22fb520
slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
name, compiled = build()
funcs = {name: compiled}
body, reloc = compiled
check(len(body) == len(data(s)) == 89 and reloc == [
    dict(offset=p, kind=9, width=4, addend=-4, symbol="_rjem_sdallocx") for p in (36, 77)], reloc)
check(body[34:36] == b"\xff\x15" and body[75:77] == b"\xff\x25", "call and tail")
check(branches(body) == [(11, "je", 81), (20, "jle", 43), (46, "je", 81),
                         (51, "je", 81), (60, "je", 81)], "branches")
controls = []
for kind, alt in [("cow", build(buffer="std::borrow::Cow<'static, str>")),
                  ("tuple", build(pair="(Buffer, Option<Either>)"))]:
    other, (candidate, fields) = alt
    check(len(candidate) == 89 and fields == reloc, kind)
    diff = compare(candidate, data(s), fields)["non_relocation_difference_offsets"]
    check((not diff) == (kind == "cow"), kind)
    controls.append(dict(kind=kind, symbol=other, sha256=sha(candidate), differences=diff))
    print(kind, len(candidate), diff)

lsdas = {int(r["start_va"], 16): int(r["lsda_va"], 16)
         for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["lsda_va"]}
parents = []
for caller in (0x22d02d0, 0x22d3e70, 0x22d4840, 0x22d5210, 0x22d6660):
    check(len(data(caller)) == 2500, caller)
    ops = {i.address-caller: i for i in decoder.disasm(data(caller), caller)}
    rows = landing_pads(lsdas[caller])
    paths = []
    for start, length, pad, action in rows:
        site = 2215 if pad == 2203 else 2406
        setup = [(i.mnemonic, i.op_str) for p, i in ops.items() if pad <= p < site]
        expected = [("mov", "r15, rax")]
        expected += ([("mov", "rax, qword ptr [rsp + 0x18]"), ("lea", "rdi, [rax + 0x10]")]
                     if pad == 2203 else [("mov", "rdi, r13")])
        check(setup == expected, (caller, pad))
        check(ops[site].mnemonic == "call" and ops[site].operands[0].imm == s, site)
        paths.append(dict(range=[start, start+length], landing=caller+pad, call=caller+site))
    parents.append(dict(start=caller, lsda=lsdas[caller], paths=paths))
    print(hex(caller), hex(lsdas[caller]), [hex(p["call"]) for p in paths])
register(s, name, "optional pair", [slot, slot], dict(parents=parents, controls=controls))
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
