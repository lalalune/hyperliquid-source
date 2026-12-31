"""RE-008 #3926. Rebuild the map constructor for five entry types, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "certificate", HERE.parent / "RE-008-node115-consensus-identity-batch-24/verify.py")
certificate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certificate)
prior, Leaf, analyze = certificate.prior, certificate.Leaf, certificate.hashing.analyze
from verify import Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL = prior.PC32, prior.PLT32, prior.GOTPCREL
# GOT slot of each merge sort instance: function named by its relative relocation.
SORTS = {0x64e8658: 0x4f44890, 0x64eb2c0: 0x4f3f000, 0x64e8670: 0x4f383e0, 0x64e8640: 0x4f3b0f0, 0x64e9330: 0x36f7770,
         0x64e9120: 0x36eac80, 0x64e8000: 0x36ef330, 0x64eb2c8: 0x4f3bf00}
prior.SLOTS = {prior.SDALLOCX: 0x635de30, **SORTS}
NODE = prior.NODE
DEDUP, SHRINK = r"3vec16Vec\$LT\$T\$C\$A\$GT\$8dedup_by17h", "VecDeque$LT$T$C$A$GT$9shrink_to"
INSERT = "smallsort25insertion_sort_shift_left"

# (#115 address, size, consensus source file that uses it)
DEDUPS = [(0x2318720, 312, "state.rs"), (0x5b2e870, 290, "node_ips.rs"), (0x5b2d1d0, 312, "validator_set.rs"),
          (0x2318520, 499, None), (0x3d99000, 312, None), (0x3d9a120, 249, None)]
# (address, size, dedup, dedup size, tree, shrink, insertion sort, merge sort slot, consensus source file, caller)
BUILDERS = [
    (0x2db0090, 289, 0x2318720, 312, 0x23a87b0, 0x24ce380, 0x26c6ef0, 0x64e8658, "state.rs", 0x2e1b6b0),
    (0x4dbfa80, 294, 0x5b2e870, 290, 0x5167540, 0x5803460, 0x53e50c0, 0x64eb2c0, "node_ips.rs", 0x5b2b150),
    (0x4dc0200, 289, 0x5b2d1d0, 312, 0x5162ae0, 0x58027b0, 0x53e5db0, 0x64e8670, "validator_set.rs", 0x595cb30),
    (0x2dafd30, 297, 0x2318520, 499, 0x23abf60, 0x24d0960, 0x26c75f0, 0x64e8640, None, None),
    (0x3cc5980, 289, 0x3d99000, 312, 0x3880db0, 0x4563680, 0x436ca80, 0x64e9330, None, None),
    (0x3cc5bd0, 294, 0x3d9a120, 249, 0x387b360, 0x4565590, 0x4370370, 0x64e9120, None, None),
    (0x3cc5ef0, 289, 0x3d99000, 312, 0x38904f0, 0x4563680, 0x436ca80, 0x64e8000, None, None),
    (0x4dbf230, 289, 0x5b2d1d0, 312, 0x51579b0, 0x58027b0, 0x53e5db0, 0x64e8000, None, None),
    (0x4dbfe90, 294, 0x5b2d650, 357, 0x516a900, 0x580ac70, 0x53eed40, 0x64eb2c8, None, None),
    (0x4dbffc0, 289, 0x5b2d1d0, 312, 0x516c140, 0x58027b0, 0x53e5db0, 0x64e8658, None, None),
    (0x4dc0330, 297, 0x5b2d7c0, 499, 0x5166d60, 0x5801ca0, 0x53e6aa0, 0x64e8640, None, None),
]


def build(edit=lambda name, source: source):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for source in (HERE / "source").iterdir():
            (tmp / source.name).write_text(edit(source.name, source.read_text()))
        for args in (prior.UPSTREAM, NODE):
            subprocess.run(args, check=True, cwd=tmp)
        return [Leaf(f.read_bytes()) for f in sorted((tmp / "out").glob("*.rcgu.o"))]


def functions(objects, pattern):
    return {name: (obj, index, n) for obj in objects for name, kind, index, value, n in obj.syms
            if kind == 2 and index and value == 0 and re.search(pattern, name)}


def record(target, objects, name, role, start, size, edges, file):
    row, body = analyze(target, objects, role, re.escape(name)+"$", start, size, edges)
    return row | dict(consensus_source=f"node/src/consensus/{file}" if file else None), body


def calls(target, caller, callee):
    """The consensus function that uses a builder calls it directly and names its source file."""
    body = target.body(caller)
    return any(body[i] == 0xe8 and caller+i+5+int.from_bytes(body[i+1:i+5], "little", signed=True) == callee
               for i in range(len(body)-4))


def names_file(target, caller, file):
    """A RIP-relative operand of the function leads to a panic location in the file."""
    want, body = f"node/src/consensus/{file}".encode(), target.body(caller)
    data, text = (target.sections[n] for n in (".data.rel.ro", ".rodata"))
    for i in range(len(body)-3):
        at = caller+i+4+int.from_bytes(body[i:i+4], "little", signed=True)
        path = target.relative.get(at)
        inside = data["address"] <= at <= data["address"]+data["size"]-24
        if path and inside and text["address"] <= path <= text["address"]+text["size"]-len(want):
            length = int.from_bytes(target.read(".data.rel.ro", at+8, 8), "little")
            if length == len(want) and target.read(".rodata", path, length) == want:
                return True
    return False


def rebuild(target):
    objects = build()
    dedups, builders = functions(objects, DEDUP), functions(objects, r"4node3map5build17h")
    check((len(dedups), len(builders)) == (5, 5), "one instance for each entry type")
    by_size = {n: name for name, (_, _, n) in dedups.items()}
    by_dedup = {dedups[next(obj.relocs(index))[3]][2]: name for name, (obj, index, _) in builders.items()}
    check(len(by_size) == len(by_dedup) == 5, "the entry type is known from the dedup size")
    rows = []
    for start, size, file in DEDUPS:
        rows.append(record(target, objects, by_size[size], "keep the last entry of equal keys", start, size, [], file))
    for start, size, dedup, width, tree, shrink, insert, sort, file, caller in BUILDERS:
        name = by_dedup[width]
        edges = [("3vec16Vec$LT$T$C$A$GT$8dedup_by", PLT32, dedup),
                 ("BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator", PLT32, tree),
                 (SHRINK, PLT32, shrink), (INSERT, PLT32, insert), ("6stable14driftsort_main", GOTPCREL, sort),
                 prior.FREE, prior.RESUME]
        obj, index, _ = builders[name]
        called = [r[3] for r in obj.relocs(index)]
        for at, dest in ((0, dedup), (2, shrink), (3, insert)):
            (_, _, n), = functions(objects, re.escape(called[at])+"$").values()
            check(n == len(target.body(dest)), ("size of the callee", hex(dest), n))
        if file:
            check(calls(target, caller, start) and names_file(target, caller, file), ("consensus caller", hex(start)))
        rows.append(record(target, objects, name, "build a map from entries", start, size, edges, file))
    code, records = b"", []
    for row, body in rows:
        records.append(row | {"source_offset": len(code)})
        code += body
    return records, code


def control():
    """Keeping the first of equal entries instead. No dedup may then have its #115 size."""
    swap = "std::mem::swap(later, kept);"

    def edit(name, source):
        check(name != "node.rs" or source.count(swap) == 1, "one swap")
        return source.replace(swap, "")
    sizes = sorted(n for _, _, n in functions(build(edit), DEDUP).values())
    check(sizes and not set(sizes) & {size for _, size, _ in DEDUPS}, "first-entry control")
    return dict(edit="remove the swap", dedup_sizes=sizes)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    del known["locations"]
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, control=control(), records=records)
    for name, content in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(content+"\n")
        check((HERE / name).read_text() == content+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges,", r["consensus_source"] or "other callers")
    total = sum(r["end"]-r["start"] for r in records)
    ours = [r for r in records if r["consensus_source"]]
    print(f"PASS #115 map construction, {len(records)} FDEs, {total} bytes, {total} corruption controls, two builds, "
          f"first-entry control differs. Used from consensus sources: {len(ours)} FDEs, "
          f"{sum(r['end']-r['start'] for r in ours)} bytes")


if __name__ == "__main__":
    main()
