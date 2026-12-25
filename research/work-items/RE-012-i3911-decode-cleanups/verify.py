"""Check the block callback releases in HyperEVM."""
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
shard = Path("research/byte-windows/transport-decode-cleanups.json")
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
    ident = f"node115-decode-cleanups-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="transport", dependency="rust-core",
                         label=f"transport decode result cleanup model, original type unknown ({name})",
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
        return extract(obj, "second|other|pair_drop|repr_bitpacked")


source = (here / "probe.rs").read_text()
funcs = build(source)
swapped = build(source.replace("Io(usize, std::io::Error)", "Io(std::io::Error, usize)"))
for key, pos in [("other", 46), ("second", 54)]:
    check([i for i,(x,y) in enumerate(zip(funcs[key][0], swapped[key][0], strict=True)) if x != y] == [pos], key)
control = build(source.split("#[no_mangle]\npub static RELEASE")[0])
check(len(control["second"][0]) == 67, "address taken control")
io, pair = 0x57e1970, 0x57e44e0
prior, = [w for w in windows if w["start"] == io and w["end"] == ends[io]]
src = prior["source"]
off = src["offset"]
old = Path(src["path"]).read_bytes()[off:off+src["length"]]
check(sha(old) == src["body_sha256"] and old == data(io), io)
def references(a):
    return [i.address+i.size+i.disp for i in decoder.disasm(data(a), a)
            if i.mnemonic in ("call", "jmp") and "rip" in i.op_str]

check(references(io) == [slot]*4, io)
refs = references(pair)
check(refs == [0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x64e4fa0, 0x64df4c0], refs)
check([relative[r] for r in refs[:4]] == [0x5a8d7c0, 0x5a8b3e0, 0x5a8e7c0, 0x5a8b3e0], refs)
print("address not taken", len(control["second"][0]), "pair references", [hex(v) for v in refs])
for s, name, caller, pc, decode, expected, positions in [
    (0x57d82b0, "other", 0x5860830, 0x586095a, 0x4e49110, [slot, io], [39, 48]),
    (0x57d8f30, "second", 0x5860bb0, 0x5860cb7, 0x4e49490, [pair, slot, io], [13, 47, 56]),
]:
    ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
    calls = [i.operands[0].imm for i in ops.values() if i.mnemonic == "call" and i.op_str.startswith("0x")]
    check(decode in calls and ops[pc].mnemonic == "call" and ops[pc].operands[0].imm == s
          and ops[pc+8].operands[0].imm == 0x63f0a50, pc)
    body, rel = funcs[name]
    check(len(body) == len(data(s)) and [r["offset"] for r in rel] == positions, rel)
    lengths = []
    for r, dst in zip(rel, expected, strict=True):
        if dst == slot:
            check(r["kind"] == 9 and r["symbol"] == "_rjem_sdallocx", r)
            continue
        child = r["symbol"].removeprefix(".text.")
        check(r["kind"] == 4 and ("pair_drop" if dst == pair else "repr_bitpacked") in child, r)
        lengths.append([len(funcs[child][0]), len(data(dst))])
    print(hex(caller), hex(pc), hex(s), lengths)
    register(s, name, "decode result", expected, dict(caller=caller, call=pc, decode=decode,
             child_lengths=lengths, prior_io=prior["id"], pair_slots=refs if pair in expected else []))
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
