"""Check the staged entries consumed before iterator cleanup."""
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
shard = Path("research/byte-windows/exchange-staged-entries.json")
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
    ident = f"node115-staged-entries-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="rust-core",
                         label=f"staged exchange entries cleanup model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO O2 unplaced compiler section",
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
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=2", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|Entry")


tables = {int(r["start_va"],16): int(r["lsda_va"],16)
          for r in csv.DictReader(fde.decode().splitlines(),delimiter="\t") if r["lsda_va"]}

def call_sites(start):
    p = start
    def read():
        nonlocal p
        n = shift = 0
        while True:
            b = elf[p]
            p += 1
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7
    check(elf[p:p+2] == b"\xff\x9b", p)
    p += 2
    read()
    check(elf[p] == 1, p)
    p += 1
    size = read()
    end = p + size
    while p < end:
        yield p, [read() for _ in range(4)]
    check(p == end, end)

s, caller, entry, iterator = 0x2307c30, 0x231be40, 0x23023a0, 0x2826700
funcs = build((here / "probe.rs").read_text())
body, fields = funcs["second"]
check(len(body) == 98 and [(r["offset"],r["kind"]) for r in fields] == [(36,4),(82,9)]
      and fields[1]["symbol"] == "_rjem_sdallocx", fields)
nested = fields[0]["symbol"].removeprefix(".text.")
row, rel = funcs[nested]
diff = compare(row,data(entry),rel)["non_relocation_difference_offsets"]
check(diff == list(range(25,35))+list(range(102,112)) and slots(data(entry),entry,rel) == [slot]*4, diff)
prior = []
for addr in [entry,iterator]:
    w, = [w for w in windows if w["start"] == addr and w["end"] == ends[addr]]
    src = w["source"]
    off = src["offset"]
    old = Path(src["path"]).read_bytes()[off:off+src["length"]]
    edges = json.loads(Path(w["relocations"]["path"]).read_text())
    for key in w["relocations"]["pointer"]:
        edges = edges[key]
    check(sha(old) == src["body_sha256"] and compare(old,data(addr),edges)["relocation_qualified"],addr)
    check(slots(data(addr),addr,edges) == ([slot]*4 if addr == entry else [0x2776f90,slot]),addr)
    prior.append(w["id"])
lsda = tables[caller]
rows = list(call_sites(lsda))
check([r for _,r in rows][:3] == [[63,19,308,0],[172,5,295,0],[207,5,257,0]], rows)
ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
check(ops[caller+172].operands[0].imm == ops[caller+207].operands[0].imm == 0x2776f90,caller)
check(ops[0x231be9e].operands[1].imm * 81 % (1<<64) == 1, "inverse")
check([ops[a].op_str for a in (0x231beac,0x231beb0,0x231beb5)] ==
      ["qword ptr [rsp], r15","qword ptr [rsp + 8], rbp","qword ptr [rsp + 0x10], r12"], "stack")
pc = caller+295+6
check(ops[pc-3].op_str == "rdi, rsp" and ops[pc].operands[0].imm == s
      and ops[pc+10].op_str == "rdi, rbx" and ops[pc+13].operands[0].imm == iterator
      and ops[pc+21].operands[0].imm == 0x63f0a50,pc)
print(hex(lsda),hex(pc),hex(s),prior)
print("local row differences",diff)
register(s, "second", "staged entries", [entry,slot],dict(caller=caller,call=pc,lsda=lsda,
         prior=prior,row_diff=diff,iterator=iterator))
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
