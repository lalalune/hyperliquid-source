"""Rebuild Rust drop glue from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections

EXPECTED_OFFLINE_LOG_EXACT = ['start layout bytes raw non_field slots skips calls', '0x2c934a0 Prefix 66 58 58 2 3 2', '0x2dda040 Direct 65 57 57 2 3 4', '0x2ed8e80 Both 60 53 52 2 2 1', '0x562d2a0 Prefix 66 60 58 2 3 4', '0x5946910 Direct3 60 54 52 2 2 4']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-stride-scheduling.json")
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


def compile_drops(*flags):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=2", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        *flags, str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe[.][.]")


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
rela = sec[".rela.dyn"]
relative = {slot: add for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
got, = [slot for slot, add in relative.items() if add == 0x635de30]
check(got == 0x64df4a0, "allocator slot")
targets = [int(line, 16) for line in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 5 and sorted(set(targets)) == targets, "cohort")
refs = {s: [] for s in targets}
# Prefilter direct calls, then decode from the enclosing FDE start.
for start, end in sorted(ends.items()):
    buf = elf[start+shift:end+shift]
    j = buf.find(b"\xe8")
    while 0 <= j <= len(buf)-5:
        site = start+j
        dest = site+5+struct.unpack_from("<i", buf, j+1)[0]
        if dest in refs:
            prev = None
            for ins in decoder.disasm(buf, start):
                if ins.address >= site:
                    if ins.address == site and ins.mnemonic == "call" and ins.size == 5:
                        check(prev and prev.mnemonic in ("lea", "mov") and prev.op_str.startswith("rdi, "), site)
                        refs[dest].append(dict(caller=start, site=site, argument=prev.mnemonic+" "+prev.op_str))
                    break
                prev = ins
        j = buf.find(b"\xe8", j+1)


def build(*flags):
    result = {}
    for name, (body, fields) in compile_drops(*flags).items():
        key = name.split("probe..")[1].split("$")[0]
        check(key not in result, name)
        result[key] = (name, body, fields)
    check(set(result) == {"Direct", "Both", "Prefix"}, "probe inventory")
    return result


def inspect_body(key, body, fields):
    ins = list(decoder.disasm(body, 0))
    transfers = [i for i in ins if i.mnemonic in ("call", "jmp")]
    count = 2
    check(len(fields) == len(transfers) == count and ins[-1].mnemonic == "ret"
          and ins[-1].address+1 == len(body), key)
    check([i.mnemonic for i in transfers] == ["call"]*(count-1)+["jmp"], key)
    branches = []
    start = 0
    for jump, field in zip(transfers, fields):
        check(field == dict(offset=jump.address+jump.disp_offset, width=4, kind=9,
                            symbol="_rjem_sdallocx", addend=-4), field)
        check(jump.operands[0].mem.base == capstone.x86.X86_REG_RIP and
              jump.disp_size == 4 and jump.disp == 0, key)
        block = [i for i in ins if start <= i.address < jump.address]
        skips = [i for i in block if i.mnemonic in ("je", "jo", "jae", "jle")]
        expected = ["je"]
        if jump.mnemonic == "jmp" and key != "Both":
            expected = ["jle"] if key == "Direct3" else ["jo", "jae"]
        check([i.mnemonic for i in skips] == expected, key)
        start = jump.address+jump.size
        for skip in skips:
            check(skip.size == 2 and skip.operands[0].imm == start, key)
            branches.append([skip.address, start])
    return branches



def instructions(body):
    return [(i.mnemonic, i.op_str) for i in decoder.disasm(body, 0)]


default = build()
burr = build("-Cllvm-args=-pre-RA-sched=list-burr")
ilp = build("-Cllvm-args=-pre-RA-sched=list-ilp")
level3 = build("-Copt-level=3")
objects = {**burr, "Direct3": level3["Direct"]}
blob = bytearray()
offsets, controls = {}, {}
for key, (_, body, fields) in sorted(objects.items()):
    offsets[key] = len(blob)
    blob.extend(body)
    if key == "Direct3":
        continue
    check(ilp[key][1:] == (body, fields), key)
    _, baseline, old_fields = default[key]
    check(old_fields == fields and len(body) == len(baseline), key)
    old, new = instructions(baseline), instructions(body)
    check(sorted(old) == sorted(new) and old != new, key)
    moved = [i for i, pair in enumerate(zip(old, new)) if pair[0] != pair[1]]
    check(len(moved) == 5, moved)
    first, second = moved[0], moved[3]
    check(moved == [first, first+1, first+2, second, second+1], moved)
    for idx, count in [(first, 3), (second, 2)]:
        block = old[idx:idx+count]
        check([op for op, _ in block] == (["shl", "lea", "mov"] if count == 3 else ["shl", "mov"]), key)
        check(new[idx:idx+count] == block[-1:]+block[:-1] and block[-1][1].startswith("rdi, qword ptr [rbx"),
              key)
    check(not compare(baseline, body, fields)["relocation_qualified"], key)
    controls[key] = dict(default_code=baseline.hex(), moved_indices=moved,
                         ilp_sha256=sha(ilp[key][1]), level3_code=level3[key][1].hex())
check(level3["Both"][1:] == burr["Both"][1:], "ordinary pair")
check([len(level3[k][1]) for k in ("Direct", "Prefix")] == [60, 61], "guard lengths")

windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
print("start layout bytes raw non_field slots skips calls")
for s in targets:
    end = ends[s]
    ident = f"node115-stride-scheduling-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (key, (name, body, rel)), = [(k, v) for k, v in objects.items() if len(v[1]) == len(dst) and compare(v[1], dst, v[2])["relocation_qualified"]]
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and slots(dst, s, rel) == [got]*len(rel), hex(s))
    branches = inspect_body(key, body, rel)
    for pos, _ in branches:
        bad = bytearray(dst)
        bad[pos+1] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "skip control")
    for field in rel:
        bad = bytearray(dst)
        bad[field["offset"]] ^= 1
        check(compare(body, bad, rel)["relocation_qualified"]
              and slots(bad, s, rel).count(got) == len(rel)-1, "slot control")
    check(refs[s], hex(s))
    print(hex(s), key, len(body), result["raw_equal_bytes"], len(body)-4*len(rel),
          len(rel), len(branches), len(refs[s]))
    records.append(dict(start=s, end=end, layout=key, symbol=name, source_offset=offsets[key],
                        build="level3" if key == "Direct3" else "list-burr", calls=refs[s], skips=branches, relocations=rel, comparison=result,
                        allocator_slot=got, source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core" if (name.startswith("_ZN4core3ptr") and "drop_in_place" in name) or name.startswith("_RINvNtC#4core3ptr13drop_in_place") else "rust-alloc",
                         label=f"Rust {key} paired vector drop at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked skip branches and allocator slot",
                         source=dict(path=str(archive), encoding="binary", offset=offsets[key],
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
files = {archive: bytes(blob), evidence: encode(dict(target_sha256=sha(elf), controls=controls, records=records)),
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
        check(file.read_bytes() == data, file)
