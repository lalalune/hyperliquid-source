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
shard = Path("research/byte-windows/node-runtime-poller-handles.json")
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
    ident = f"node115-poller-handles-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="node-runtime", dependency="rust-core",
                         label=f"node poller handle cleanup model, original type unknown ({name})",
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
        return extract(obj, "second")


source = (here / "probe.rs").read_text()
funcs = build(source)
body, fields = funcs["second"]
check(len(body) == 66 and [r["offset"] for r in fields] == [20,45]
      and all(r["kind"] == 9 and r["symbol"] == "_rjem_sdallocx" for r in fields), fields)
control = build(source.replace("[usize; 7]", "[usize; 6]"))["second"][0]
diff = [i for i,(x,y) in enumerate(zip(body,control,strict=True)) if x != y]
check(diff == [52] and body[52] == 104 and control[52] == 96, diff)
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

for s, caller, pc, normal in [(0x2a98680,0x2aeaef0,0x2aefb01,0x2aebaec),
                              (0x2c86b80,0x2cb6500,0x2cbb0aa,0x2cb710c)]:
    ops = {i.address:i for i in decoder.disasm(data(caller),caller)}
    lsda = tables[caller]
    (entry, row), = [(at,r) for at,r in call_sites(lsda) if caller+r[2] == pc-11]
    start, length, pad, action = row
    check(length == 25 and action == 0, row)
    call, = [i for a,i in ops.items() if caller+start <= a < caller+start+length and i.mnemonic == "call"]
    addr = call.address + call.size + call.disp
    check("rip" in call.op_str and addr == 0x64df730 and relative[addr] == 0x1680e60, addr)
    check(ops[pc-11].op_str == "r14, rax" and ops[pc-8].op_str == "rdi, [rsp + 0x3210]"
          and ops[pc].mnemonic == "call" and ops[pc].operands[0].imm == s, pc)
    check(ops[normal].op_str == "rdi, qword ptr [rsp + 0x3278]" and ops[normal+11].mnemonic == "je"
          and ops[normal+13].op_str == "rax, qword ptr [rdi]" and ops[normal+16].mnemonic == "call"
          and ops[normal+16].op_str == "qword ptr [rax]", normal)
    print(hex(entry), row, hex(call.address), hex(addr), hex(pc), hex(s))
    register(s, "second", "two buffers and optional handle", [slot, slot],
             dict(caller=caller, call=pc, normal=normal, lsda=lsda, entry=entry, row=row,
                  protected=call.address, protected_slot=addr, destination=relative[addr], control_diff=diff))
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
