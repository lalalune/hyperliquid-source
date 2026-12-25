"""Check optional block cleanup and its two landing pads."""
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/consensus-block-unwind.json")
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
    ident = f"node115-block-unwind-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="consensus", dependency="rust-core",
                         label=f"Optional block cleanup model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callee and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "release|parent")


caller, child = 0x4fbbf50, 0x4f34080
source = (here / "probe.rs").read_text()
funcs = build(source)
body, fields = funcs["release"]
check(len(body) == 50 and [(r["offset"], r["kind"]) for r in fields] == [(33, 9), (46, 4)]
      and fields[0]["symbol"] == "_rjem_sdallocx", fields)
nested = fields[1]["symbol"].removeprefix(".text.")
local, _ = funcs[nested]
control, control_fields = build(source.replace("std::hint::cold_path();", ""))["release"]
check(len(control) == 50 and control[9:11] == bytes.fromhex("7026")
      and body[9:12] == bytes.fromhex("7101c3"), "placement")
prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
src = prior["source"]
target = data(child)
off = src["offset"]
old = Path(src["path"]).read_bytes()[off:off+len(target)]
check(sha(old) == src["body_sha256"] and len(target) == 443 and len(local) == 142, child)
pointer = prior["relocations"]
mask = json.loads(Path(pointer["path"]).read_bytes())
for k in pointer["pointer"]:
    mask = mask[k]
check(compare(old, target, mask)["relocation_qualified"], child)
refs = slots(target, child, mask)
check(refs == [0x4f33110, slot, 0x51dda90, 0x51dda90, 0x4f34d30, 0x63f0a50, 0x64df4c0], refs)
lsda, = [int(r["lsda_va"], 16) for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t")
         if int(r["start_va"], 16) == caller]
check(elf[lsda:lsda+5] == bytes.fromhex("ff9b55014e"), "call site table")
ops = {i.address-caller: i for i in decoder.disasm(data(caller), caller)}
print("control", control.hex(), "parent", prior["id"], len(local), len(target))
for s, entry, pad, site, arg in [
    (0x4f2d880, "b10534a60800", 0x426, 0x431, "rdi, [rsp + 0x1f0]"),
    (0x4f30cd0, "fd060bea0700", 0x3ea, 0x3f2, "rdi, [rsp + 0x68]"),
]:
    check(bytes.fromhex(entry) in elf[lsda+5:lsda+83], entry)
    check(ops[pad].op_str == "rbx, rax" and ops[pad+3].mnemonic == "lea" and ops[pad+3].op_str == arg, pad)
    check(ops[site].mnemonic == "call" and ops[site].operands[0].imm == s, site)
    check(ops[site+5].mnemonic == "jmp" and ops[site+5].operands[0].imm == caller+1094, "join")
    check(ops[1094].op_str == "rdi, rbx" and ops[1097].operands[0].imm == 0x63f0a50, "resume")
    register(s, "release", "optional block", [slot, child],
             dict(caller=caller, lsda=lsda, pad=caller+pad, site=caller+site, argument=arg,
                  prior_window=prior["id"], parent_references=refs, local_parent_sha256=sha(local),
                  control=control.hex(), control_fields=control_fields))
    print(hex(caller+pad), hex(caller+site), arg, hex(s), hex(child))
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
