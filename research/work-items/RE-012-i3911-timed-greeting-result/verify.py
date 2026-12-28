"""Replay the external conditional transfer from the timed greeting decoder."""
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
shard = Path("research/byte-windows/transport-timed-greeting-result.json")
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


def branches(body, rel):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"
            and not any(r["offset"] == i.address+i.size-4 for r in rel)]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-timed-greeting-result-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body, rel) == branches(dst, rel), key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst, rel),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="transport", dependency="rust-core",
                         label=f"greeting decode unwind cleanup model, original type unknown ({name})",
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
        (path / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|release|repr_bitpacked")


source = (here / "probe.rs").read_text(encoding="utf-8")
funcs = build(source)
s, caller, greeting, io = 0x57d7e80, 0x5860cd0, 0x57e2a70, 0x57e1970
body, fields = funcs["second"]
check(len(body) == 66 and [(r["offset"],r["kind"]) for r in fields] == [(15,4),(53,9),(62,4)], fields)
check(body[13:15] == bytes.fromhex("0f85") and body[2:10] == (2**63+5).to_bytes(8,"little")
      and "release" in fields[0]["symbol"] and fields[1]["symbol"] == "_rjem_sdallocx"
      and "repr_bitpacked" in fields[2]["symbol"], fields)
check(list(decoder.disasm(data(s),s))[2].operands[0].imm == greeting, greeting)
lengths = []
for child, field in [(greeting,fields[0]),(io,fields[2])]:
    prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
    src = prior["source"]
    off = src["offset"]
    target = data(child)
    old = Path(src["path"]).read_bytes()[off:off+len(target)]
    check(sha(old) == src["body_sha256"], child)
    if child == io:
        check(old == target, child)
    else:
        rel = json.loads(Path(prior["relocations"]["path"]).read_text(encoding="utf-8"))
        for key in prior["relocations"]["pointer"]:
            rel = rel[key]
        check(compare(old,target,rel)["relocation_qualified"], child)
        check(slots(target,child,rel) == [slot,0x57e5b20,slot,slot,slot], child)
    local = funcs[field["symbol"].removeprefix(".text.")][0]
    lengths.append([len(local),len(target)])
    print(prior["id"], lengths[-1])
lsda, = [int(r["lsda_va"],16) for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t")
         if int(r["start_va"],16) == caller]
check(elf[lsda:lsda+25] == bytes.fromhex("ff9b25011f006d00006d37990200a4014b0000ef0128990200"), lsda)
ops = {i.address:i for i in decoder.disasm(data(caller), caller)}
pc = caller+281+8
check(ops[0x5860d25].operands[0].imm == 0x4e483d0 and ops[pc-5].op_str == "rdi, [rsp + 0x28]"
      and ops[pc].mnemonic == "call" and ops[pc].operands[0].imm == s
      and ops[pc+8].operands[0].imm == 0x63f0a50, pc)
print(hex(lsda), hex(pc), hex(s), branches(body,fields))
register(s, "second", "160-byte greeting result", [greeting,slot,io],
         dict(caller=caller,call=pc,lsda=lsda,child_lengths=lengths))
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
