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

EXPECTED_OFFLINE_LOG_EXACT = ['start layout bytes raw non_field slots skips calls', '0x15acda0 Mixed 52 44 44 2 2 5', '0x174ee40 Mixed 52 44 44 2 2 5', '0x23085b0 Triple 96 84 84 3 6 1', '0x2308610 Twins 66 58 58 2 4 1', '0x2abc870 Mixed 52 44 44 2 2 5', '0x2e7bfc0 Mixed 52 44 44 2 2 2', '0x5b1b7f0 Triple 96 87 84 3 6 4', '0x5b1b850 Twins 66 60 58 2 4 2']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-owned-storage.json")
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
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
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
check(len(targets) == 8 and sorted(set(targets)) == targets, "cohort")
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
    check(set(result) == {"Mixed", "Twins", "Triple"}, "probe inventory")
    return result


def inspect_body(key, body, fields):
    ins = list(decoder.disasm(body, 0))
    transfers = [i for i in ins if i.mnemonic in ("call", "jmp")]
    count = 3 if key == "Triple" else 2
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
        skips = [i for i in block if i.mnemonic == "je"]
        check(len(skips) == (1 if key == "Mixed" else 2), key)
        start = jump.address+jump.size
        for skip in skips:
            check(skip.size == 2 and skip.operands[0].imm == start, key)
            branches.append([skip.address, start])
    return branches


objects = build()
swap = build("--cfg", "swap")
ordinary = build("--cfg", "ordinary")
blob = bytearray()
offsets, controls = {}, {}
for key, (_, body, fields) in sorted(objects.items()):
    offsets[key] = len(blob)
    blob.extend(body)
    _, alt, reloc = swap[key]
    differences = [i for i, (x, y) in enumerate(zip(body, alt)) if x != y]
    check(len(alt) == len(body) and fields == reloc and
          len(differences) == {"Mixed": 1, "Twins": 2, "Triple": 3}[key]
          and all(body[i]-alt[i] == 8 for i in differences), key)
    controls[key] = dict(swap_offsets=differences, swapped_sha256=sha(alt))
    _, other, other_fields = ordinary[key]
    check(len(body) == len(other) and (body == other) == (key != "Mixed"), key)
    controls[key].update(ordinary_sha256=sha(other), ordinary_fields=other_fields)

windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
print("start layout bytes raw non_field slots skips calls")
for s in targets:
    end = ends[s]
    ident = f"node115-owned-storage-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (key, (name, body, rel)), = [(k, v) for k, v in objects.items() if len(v[1]) == len(dst)]
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and slots(dst, s, rel) == [got]*len(rel), hex(s))
    for variant, matches in [(swap, False), (ordinary, key != "Mixed")]:
        _, alt, fields = variant[key]
        check(compare(alt, dst, fields)["relocation_qualified"] == matches, key)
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
                        calls=refs[s], skips=branches, relocations=rel, comparison=result,
                        allocator_slot=got, source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core" if (name.startswith("_ZN4core3ptr") and "drop_in_place" in name) or name.startswith("_RINvNtC#4core3ptr13drop_in_place") else "rust-alloc",
                         label=f"Rust {key} storage drop at {s:#x} (layout representative)",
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
