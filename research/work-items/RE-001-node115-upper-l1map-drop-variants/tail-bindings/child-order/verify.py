"""Replay from repository root with the #115 FDE index and Rust 1.95.0."""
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
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def location(obj, name):
    # Follow the Rust Location's R_X86_64_64 pointer through the ET_REL symtab.
    sec = list(sections(obj))

    def data(s):
        return obj[s["offset"]:s["offset"] + s["size"]]

    def named(n):
        s, = [s for s in sec if s["name"] == n]
        return data(s)

    record = named(name)
    check(struct.unpack("<QQII", record) == (0, 95, 600, 48), name)
    pos, info, add = struct.unpack("<QQq", named(".rela" + name))
    check(pos == 0 and info & 0xffffffff == 1, name)
    idx, offset = struct.unpack_from("<HQ", named(".symtab"), (info >> 32)*24 + 6)
    path = data(sec[idx])[offset+add:offset+add+95]
    check(path.endswith(b"/alloc/src/collections/btree/navigate.rs"), path)
    return path, record[8:]


def build(units):
    funcs = {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", f"codegen-units={units}", "-C", "save-temps", "--out-dir", tmp,
                        str(here / "probe.rs")], check=True)
        for obj in Path(tmp).glob("probe.probe.*.rcgu.o"):
            for name, (code, rel) in extract(obj, "drop_in_place.*BTreeMap").items():
                check(name not in funcs and len(rel) == 6, name)
                check([r["kind"] for r in rel] == [9]*4 + [2, 9], name)
                check(all(r["addend"] == -4 and r["width"] == 4 and
                          code[r["offset"]:r["offset"]+4] == bytes(4) for r in rel), name)
                check(all(r["symbol"] == "_rjem_sdallocx" for r in rel[:4])
                      and rel[-1]["symbol"].endswith("6option13unwrap_failed"), name)
                funcs[name] = code, rel, location(obj.read_bytes(), rel[4]["symbol"])
    return funcs


def order(a, b):
    old, new = [list(decoder.disasm(body, 0)) for body in (a, b)]
    check(len(old) == len(new) and sum(i.size for i in old) == len(a)
          and sum(i.size for i in new) == len(b), "partial decode")
    pairs = []
    i = 0
    while i < len(old):
        x, y = old[i], new[i]
        check(x.address == y.address, i)
        if x.bytes == y.bytes:
            i += 1
            continue
        check(i+1 < len(old) and old[i+1].bytes == y.bytes and new[i+1].bytes == x.bytes, i)
        pairs.append((x.address, x.mnemonic, x.op_str, y.mnemonic, y.op_str))
        i += 2
    mov = ("mov", "eax, 0", "mov", "rdi, rbx")
    check([p[1:] for p in pairs] == [mov, ("xor", "r13d, r13d", "xor", "eax, eax"), mov], pairs)
    return ",".join(str(p[0]) for p in pairs)


layouts = {int(s, 16): name for s, name in csv.reader(
    (here / "layouts.tsv").read_text().splitlines(), delimiter="\t", strict=True)}
one, two = build(1), build(2)
check(len(layouts) == 11 and set(layouts.values()) == one.keys() == two.keys(), "symbols")
(path, fields), = {v[2] for v in [*one.values(), *two.values()]}


def pinned(file, digest):
    data = Path(file).read_bytes()
    check(hashlib.sha256(data).hexdigest() == digest, file)
    return data


elf = pinned("artifacts/node/115/hl-node", "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
index = pinned("work/index/node-115-fde.tsv", "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(index.decode().splitlines(), delimiter="\t", strict=True) if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}


def read(section, va, n):
    s = sec[section]
    delta = va - s["address"]
    check(0 <= delta <= s["size"] - n, hex(va))
    off = s["offset"] + delta
    return elf[off:off+n]


rela = sec[".rela.dyn"]
relative = {va: add for va, kind, add in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if kind == 8}
alloc, = [s for s, a in relative.items() if a == 0x635de30]
unwrap, = [s for s, a in relative.items() if a == 0x1680c10]
ro = sec[".rodata"]
copies = {s for s, a in relative.items() if ro["address"] <= a <= ro["address"]+ro["size"]-len(path)
          and read(".rodata", a, len(path)) == path and read(".data.rel.ro", s+8, 16) == fields}


def witnesses():
    # Exclude the entire cohort span, even the intervening FDEs, before reading text.
    lo, hi = min(layouts), max(ends[s] for s in layouts)
    for s, end in sorted(ends.items()):
        if end-s < 17 or (end > lo and s < hi):
            continue
        tail = read(".text", end-17, 17)
        if tail[:3] != b"\x48\x8d\x3d" or tail[7:9] != b"\xff\x15" or tail[13:] != b"\x0f\x0b"*2:
            continue
        dest = end-10 + struct.unpack_from("<i", tail, 3)[0]
        if dest in copies and end-4 + struct.unpack_from("<i", tail, 9)[0] == unwrap:
            yield s, dest


refs = list(witnesses())
left = max(r for r in refs if r[0] < min(layouts))
right = min(r for r in refs if r[0] > max(layouts))
check(left[1] == right[1] and len(copies) > 1, (left, right))
slots = [alloc]*4 + [left[1], unwrap]
print("copies", len(copies), "flanks", hex(left[0]), hex(right[0]), "slots", *map(hex, slots))
print("start bytes swap_offsets fields cgu1_diff cgu2_diff placed_diff placed_sha256")
placed = {}
for s, symbol in layouts.items():
    old, before, _ = one[symbol]
    code, rel, _ = two[symbol]
    swaps = order(old, code)
    check([r["offset"] for r in before] == [r["offset"] for r in rel], symbol)
    check(ends[s]-s == len(code), hex(s))
    body = bytearray(code)
    for r, slot in zip(rel, slots):
        off = r["offset"]
        struct.pack_into("<i", body, off, slot + r["addend"] - (s + off))
    placed[s] = bytes(body)
    target = read(".text", s, len(code))
    diffs = [len(compare(b, target, rs)["non_relocation_difference_offsets"])
             for b, rs in [(old, before), (code, rel)]]
    raw = sum(x != y for x, y in zip(body, target))
    check(diffs == [18, 0] and raw == 0, hex(s))
    check(not compare(bytes([code[0]^1])+code[1:], target, rel)["relocation_qualified"], symbol)
    for r in rel:
        bad = body.copy()
        bad[r["offset"]] ^= 1
        check(bad != target and compare(bad, target, rel)["relocation_qualified"], symbol)
    print(hex(s), len(body), swaps, ",".join(str(r["offset"]) for r in rel),
          *diffs, raw, hashlib.sha256(body).hexdigest())


def check_predictions(emit):
    # Retain #11320 as a diagnostic. Its operands were predicted from node #115.
    # Bind the comparison to the historical sysroot source, independently of
    # subsequent registry ownership or placements.
    imports = Path("research/work-items/RE-002-node115-sysroot-imports-link")
    records = json.loads(pinned(imports / "linked-comparison.json",
        "c365a41b8c3b00783de54e1d5591dd29561bd99829fd6242ec25267245b6cd0d"))["records"]
    linked = pinned(imports / "linked-code.bin",
        "191d0ef33c66952d1e426e69d1ee39b82cef310195e5be96d28341aac3df669e")
    binary = here / "placed.bin"
    blob = bytearray()
    for i, s in [(239, 0x246e590), (244, 0x2470e10), (253, 0x2474870)]:
        old = records[i]
        check(old["id"] == f"node115-rsc-{s:x}" and old["start"] == s, hex(s))
        body = placed[s]
        code, rel, _ = two[layouts[s]]
        check(hashlib.sha256(code).hexdigest() == old["unlinked_sha256"], hex(s))
        off = rel[4]["offset"]
        check(old["relocations"] == [{"addend": -4, "kind": 2, "offset": off, "width": 4}], hex(s))
        pos = old["source_offset"]
        raw = linked[pos:pos+len(body)]
        check(hashlib.sha256(raw).hexdigest() == old["source_body_sha256"], hex(s))
        check(len(raw) == len(body) == old["end"]-s and
              [i for i, (a, b) in enumerate(zip(raw, body)) if a != b] == list(range(off, off+4)), hex(s))
        check(old["target_body_sha256"] == hashlib.sha256(body).hexdigest(), hex(s))
        blob.extend(body)
    check(len(blob) == 2543, "prediction size")
    if emit:
        binary.write_bytes(blob)
    else:
        check(binary.read_bytes() == blob, binary)


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
check_predictions(bool(sys.argv[1:]))
