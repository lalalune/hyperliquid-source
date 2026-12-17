"""Static node #115 wrapper placement. Run at repository root after make fde-index."""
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
from byte_progress import compare
from elf_index import sections

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
original = here.parent / "paired-objects"
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(units):
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", f"codegen-units={units}", "-C", "save-temps", "--out-dir", tmp,
                        str(original / "probe.rs")], check=True)
        for obj in Path(tmp).glob("probe.probe.*.rcgu.o"):
            for name, body in extract(obj, "drop_in_place").items():
                check(name not in out, name)
                out[name] = body
    return out


def resolve(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "release")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
symbols = {int(k, 16): v for k, v in csv.reader(
    (here / "symbols.tsv").read_text().splitlines(), delimiter="\t")}
check(len(symbols) == 16 and len(set(symbols.values())) == 11, "cohort")
lo, hi = min(symbols), ends[max(symbols)]
outside = [s for s, end in ends.items() if end <= lo or s >= hi]
one, two = build(1), build(2)
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]
rela = sec[".rela.dyn"]
relative = {a: v for a, k, v in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
alloc, = [a for a, v in relative.items() if v == 0x635de30]
unwrap, = [a for a, v in relative.items() if v == 0x1680c10]


def text(s):
    return elf[s+shift:ends[s]+shift]


def candidates(name):
    body, rel = two[name]
    check("BTreeMap" in name and [r["kind"] for r in rel] == [9]*4 + [2, 9], name)
    matches = {}
    for s in outside:
        if ends[s]-s != len(body):
            continue
        code = text(s)
        if not compare(body, code, rel)["relocation_qualified"]:
            continue
        refs = [resolve(code, s, r["offset"]) for r in rel]
        if refs[:4] == [alloc]*4 and refs[5] == unwrap:
            matches[s] = refs[4]
    check(len(matches) > 1, name)
    return matches


# Scan whole disjoint FDEs for decoded direct tail jumps, irrespective of wrapper shape.
def edges(targets):
    for s in outside:
        code = text(s)
        pos = code.find(b"\xe9")
        while 0 <= pos <= len(code)-5:
            dest = resolve(code, s, pos+1)
            if dest in targets:
                ins = list(decoder.disasm_lite(code, s))
                if sum(i[1] for i in ins) == len(code) and (s+pos, 5, "jmp", hex(dest)) in ins:
                    yield s, dest
            pos = code.find(b"\xe9", pos+1)


children = {name: one[name][1][0]["symbol"].removeprefix(".text.") for name in symbols.values()}
copies = {name: candidates(child) for name, child in children.items()}
all_edges = list(edges({a for group in copies.values() for a in group}))
votes = {}
for name, group in copies.items():
    before = [(s, t) for s, t in all_edges if s < lo and t in group]
    after = [(s, t) for s, t in all_edges if s >= hi and t in group]
    if before and after:
        left, right = max(before), min(after)
        check(left[1] == right[1], name)
        votes[name] = left, right
check(len(votes) == 10, "flanking groups")
# Even without its own two witnesses, each group must have exactly one
# member with the shared Rust Location of the other anchored groups.
print("allocator", hex(alloc), "two-sided", len(votes))
blob = bytearray()
predicted = {}
print("start copies left right location tail offset size")
for s, name in symbols.items():
    loc, = {copies[n][left[1]] for n, (left, right) in votes.items() if n != name}
    dest, = [t for t, value in copies[name].items() if value == loc]
    if name in votes:
        check(votes[name][0][1] == dest, hex(s))
    code, rel = one[name]
    check([r["kind"] for r in rel] == [4, 9] and rel[-1]["symbol"] == "_rjem_sdallocx", name)
    check(len(code) == ends[s]-s and rel[0]["offset"] == 19, hex(s))
    body = bytearray(code)
    for r, addr in zip(rel, [dest, alloc]):
        off = r["offset"]
        check(r["width"] == 4 and r["addend"] == -4 and body[off:off+4] == bytes(4), r)
        struct.pack_into("<i", body, off, addr + r["addend"] - (s + off))
    predicted[s] = len(blob), bytes(body)
    print(hex(s), ",".join(map(hex, sorted(copies[name]))),
          *([hex(x[0]) for x in votes[name]] if name in votes else ["-", "-"]),
          hex(loc), hex(dest), len(blob), len(body))
    blob.extend(body)

# Only now read the held-out wrapper bytes.
for s, (offset, body) in predicted.items():
    check(body == text(s), hex(s))
    name = symbols[s]
    for alternative in copies[name]:
        if alternative == resolve(body, s, 19):
            continue
        bad = bytearray(body)
        struct.pack_into("<i", bad, 19, alternative - s - 23)
        check(bad != text(s) and compare(bad, text(s), one[name][1])["relocation_qualified"],
              "alternate tree control")
    for r in one[name][1]:
        bad = bytearray(body)
        bad[r["offset"]] ^= 1
        check(bad != text(s), "field control")
check(len(blob) == 652, "bytes")
print("placed", len(blob), sha(blob))


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def register(emit):
    index = Path("research/byte-windows.json")
    shard = Path("research/byte-windows/foundation-lower-drop-pairs.json")
    db = json.loads(index.read_bytes())
    table = json.loads(shard.read_bytes())
    binary = here / "placed.bin"
    log = here / "offline.log"
    entries = table["windows"]
    check([w["start"] for w in entries] == list(predicted), "shard")
    for w in entries:
        s = w["start"]
        prior = w.get("prior_candidate", w.copy())
        off, code = predicted[s]
        check(prior["evidence"] == str(original / "records.json") and
              prior["target_body_sha256"] == sha(code) and prior["end"] == ends[s], hex(s))
        w.update(source_kind="Rust ThinLTO wrapper with disjoint tree and GOT placement",
                 evidence=str(log), relocations=None, prior_candidate=prior,
                 source=dict(path=str(binary), encoding="binary", offset=off,
                             length=len(code), body_sha256=sha(code)))
    if str(shard) not in db["shards"]:
        db["shards"].append(str(shard))
    for path in [original / "records.json", original / "bodies.bin", log, binary]:
        db["evidence_sha256"][str(path)] = sha(blob if path == binary else path.read_bytes())
    for path, data in [(binary, blob), (shard, encode(table)), (index, encode(db))]:
        if emit:
            path.write_bytes(data)
        else:
            check(path.read_bytes() == data, path)


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
register(bool(sys.argv[1:]))
