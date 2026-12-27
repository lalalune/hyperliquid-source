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

EXPECTED_OFFLINE_LOG_EXACT = ['start child child_bytes wrapper_bytes raw non_field calls', '0x2c84e80 0x2c85af0 584 74 68 66 2', '0x2c8f540 0x2c85af0 584 74 66 66 2', '0x5622650 0x5622a70 660 74 69 66 4', '0x562a810 0x5622a70 660 74 67 66 4', '0x59466d0 0x5946950 660 72 67 64 2']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-result-sentinels.json")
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
                        "-Cllvm-args=-inline-threshold=75", *flags, str(here / "probe.rs")], check=True)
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


def build(*args):
    funcs = compile_drops(*args)
    name, = [n for n in funcs if "probe..Wrap$" in n]
    child, = [n for n in funcs if "probe..Child$" in n]
    body, rel = funcs[name]
    check(rel[0]["symbol"] == ".text."+child, name)
    return name, body, rel, dict(symbol=child, size=len(funcs[child][0]), digest=sha(funcs[child][0]))


plain = build()
unwind = build("--cfg", "unwind")
fast = build("--cfg", "unwind", "-Copt-level=3")
single = build("--cfg", "single")
extra = build("--cfg", "extra")
check(plain[1:3] == unwind[1:3] == extra[1:3], "shared wrapper")
check(len(single[1]) == 55 and len(plain[1]) == 74 and len(fast[1]) == 72, "extents")
controls = dict(single=single[1].hex(), extra=sha(extra[1]))
blob = plain[1]+fast[1]
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
children = {0x2c85af0: 584, 0x5622a70: 660, 0x5946950: 660}
by_start = {w["start"]: w for w in windows}
records, selected = [], []
print("start child child_bytes wrapper_bytes raw non_field calls")
for s in targets:
    end = ends[s]
    ident = f"node115-result-sentinels-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    ins = list(decoder.disasm(dst, s))
    tail, = [i for i in ins if i.mnemonic == "jne"]
    child = tail.operands[0].imm
    check(child in children and ends[child]-child == children[child], hex(child))
    prior = by_start[child]
    check(prior["end"] == ends[child] and prior["target_body_sha256"] ==
          sha(elf[child+shift:ends[child]+shift]), prior["id"])
    key = {0x2c85af0: "plain", 0x5622a70: "unwind", 0x5946950: "fast"}[child]
    name, body, rel, model = {"plain": plain, "unwind": unwind, "fast": fast}[key]
    check(len(dst) == len(body) and ins[-1].address+ins[-1].size == end, key)
    check(tail.address+tail.imm_offset-s == 47 and tail.imm_size == 4, key)
    jump = ins[-1]
    check(jump.mnemonic == "jmp" and jump.operands[0].mem.base == capstone.x86.X86_REG_RIP
          and jump.address+jump.disp_offset == end-4, key)
    check(rel == [dict(offset=47, width=4, kind=4, addend=-4, symbol=".text."+model["symbol"]),
                  dict(offset=len(body)-4, width=4, kind=9, addend=-4, symbol="_rjem_sdallocx")], key)
    check(all(body[r["offset"]:r["offset"]+4] == bytes(4) for r in rel), key)
    skips = [i for i in ins if i.mnemonic in ("je", "js", "jle")]
    check([i.mnemonic for i in skips] == (["je", "jle"] if key == "fast" else ["je", "js", "je"]), key)
    check(skips[0].operands[0].imm == s+29 and all(i.operands[0].imm == s+28 for i in skips[1:]) and dst[28] == 0xc3, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and slots(dst, s, rel) == [child, got], key)
    masked = {p for r in rel for p in range(r["offset"], r["offset"]+4)}
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        survives = compare(body, bad, rel)["relocation_qualified"]
        check(survives == (pos in masked), (key, pos))
        check(not survives or slots(bad, s, rel) != [child, got], "destination control")
    check(refs[s] and all(x["argument"].startswith("lea rdi, [rsp + ") for x in refs[s]), hex(s))
    off = 74 if key == "fast" else 0
    print(hex(s), hex(child), children[child], len(body), result["raw_equal_bytes"], len(body)-8, len(refs[s]))
    records.append(dict(start=s, end=end, build=key, symbol=name, source_offset=off, child=child,
                        prior_window=prior["id"], child_model=model, calls=refs[s], relocations=rel,
                        comparison=result, allocator_slot=got, source_body_sha256=sha(body),
                        target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Rust {key} result drop at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked child, return branches and allocator slot",
                         source=dict(path=str(archive), encoding="binary", offset=off,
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
