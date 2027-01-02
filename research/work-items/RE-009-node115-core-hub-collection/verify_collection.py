"""RE-009. Trace the native two-shard hub into its concrete map collector."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed
from bole_rate115 import Image

COLLECT, DRIFT = 0x5165970, 0x4f7dfc0
# Each descriptor specifies the target of the signed field, the GOT resolution
# when present, and a required fragment of the actual object symbol.
PANIC = (0x64df4c0, 0x1680cab, "panic_in_cleanup")
DROP = (0x51b2290, None, "owned..OwnedDatabase")
QUICK = (0x64eb730, 0x4ea2a00, "stable9quicksort9quicksort")
COPY = (0x64df508, "memcpy", "memcpy")
EDGES = {
    COLLECT: {
        20: (0x5b77f30, None, "SpecFromIter"),
        85: (0x64df480, 0x6355830, "_rjem_malloc"),
        182: (0x4ce0120, None, "bulk_push"),
        243: (0x64df4a0, 0x635de30, "_rjem_sdallocx"),
        279: (0x53ea0e0, None, "insertion_sort_shift_left"),
        300: (0x64df490, 0x141e251, "handle_alloc_error"),
        313: (0x64eba90, 0x4f3d760, "driftsort_main"),
        331: DROP, 339: PANIC, 352: DROP,
        360: (0x63f0a50, None, "_Unwind_Resume"), 366: PANIC,
    },
    DRIFT: {293: QUICK, 684: COPY, 909: QUICK, 991: QUICK, 1084: COPY, 1414: QUICK},
}


def sources(binary):
    deps = binary.parent / "deps"
    stem, = [p.name for p in sorted(deps.glob("core_hub_collection-*")) if p.samefile(binary)]
    linked = Image(binary.read_bytes())
    symbols, aliases = {}, {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            address, size, _, name = line.split()
            symbols[int(address, 16)] = (name, int(size, 16))
            aliases.setdefault(int(address, 16), set()).add((name, int(size, 16)))
    sources = {}
    files = list(sorted(deps.glob(stem+".core_hub_collection-*.o")))
    files += list(sorted(deps.glob("*-"+stem.split("-")[-1]+".node115_rocksdb_checkpoint-*.o")))
    for f in sorted(files):
        blob = f.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = Object(blob)
        for key, (name, _, _) in obj.functions.items():
            sources[name] = obj, key

    def function(va):
        name, size = symbols[va]
        obj, key = sources[name]
        _, code, rels = obj.functions[key]
        require(size == len(code) and linked.exact_fde(va) == (va, va+size), "live extent")
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        require(compare(code, at(linked, va, size), masks)["relocation_qualified"], "linked bytes")
        return name, code, masks, {off: (kind, add, label) for off, kind, add, (label, _, _)
                                   in obj.edges(key)}

    def child(va, off, fragment):
        _, _, _, edges = function(va)
        k, add, label = edges[off]
        require(k in (4, 9) and add == -4 and fragment in label, "child reference")
        address = va + off + 4 + signed(at(linked, va+off, 4))
        if k == 9:
            address = linked.relative()[address]
        require((label.removeprefix(".text."), symbols[address][1]) in aliases[address],
                "linked call target")
        return address

    hub, = [addr for addr, (name, _) in symbols.items() if "8into_hub17" in name and name in sources]
    return hub, function, child


def compare_pair(start, raw, code, relocations):
    result = compare(code, raw, relocations)
    require(result["relocation_qualified"], "unmasked body difference")
    for off, (dest, _, _) in EDGES[start].items():
        require(start + off + 4 + signed(raw, off) == dest, "changed destination")
    return result


def build(binary):
    image = load_image()
    rel = image.relative()
    require(import_name(image, 0x64df508) == "memcpy" and
            import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "target imports")
    # The map specialization is identified from the core open, not from size.
    for site, dest in [(0x4e3401d, COLLECT), (0x5165983, 0x5b77f30), (0x5b77fcf, 0x543e5b0),
                       (0x543e63e, 0x57c6530), (0x4f3d828, DRIFT)]:
        require(relative(image, site, b"\xe8") == dest, "target call chain")
    require(at(image, 0x4e33ffd, 7).hex() == "66c74424480001" and
            at(image, 0x5165a76, 6).hex() == "4883fe157326", "shards or sort threshold")
    hub, function, child = sources(binary)
    coll = child(hub, 0x1c3, "BTreeMap")
    vec = child(coll, 20, "SpecFromIter")
    fold = child(vec, 0xa0, "4fold17")
    bulk = child(coll, 182, "bulk_push")
    small = child(coll, 279, "insertion_sort_shift_left")
    sorter = child(coll, 313, "driftsort_main")
    drift = child(sorter, 0xc9, "stable5drift4sort")
    drop = child(coll, 331, "owned..OwnedDatabase")
    require(drop == child(coll, 352, "owned..OwnedDatabase"), "unwind vector")
    slow = child(drop, 52, "drop_slow")
    require(slow == child(bulk, 0x122, "drop_slow") == child(bulk, 0x39b, "drop_slow"),
            "database release")
    quick, = {child(drift, off, "quicksort") for off, binding in EDGES[DRIFT].items() if binding == QUICK}
    checked = []
    for va, live in [(0x5b77f30, vec), (0x4ce0120, bulk), (0x53ea0e0, small),
                     (0x51b2290, drop), (0x1697b60, slow), (0x4f3d760, sorter)]:
        _, code, masks, _ = function(live)
        target = at(image, va, image.exact_fde(va)[1]-va)
        require(compare(code, target, masks)["relocation_qualified"], "helper body")
        checked.append(hex(va))

    rows, bodies = [], bytearray()
    for start, live, role in [(COLLECT, coll, "core collection"), (DRIFT, drift, "stable sort")]:
        name, code, masks, edges = function(live)
        _, end = image.exact_fde(start)
        target = at(image, start, end-start)
        require(edges.keys() == EDGES[start].keys() and len(edges) == len(masks), "edge inventory")
        bindings = []
        for off, (dest, address, fragment) in EDGES[start].items():
            kind, add, label = edges[off]
            opcode = b"\xe8" if address is None else b"\xff\x15"
            require(kind == (4 if address is None else 9) and add == -4 and fragment in label and
                    code[off-len(opcode):off] == opcode and code[off:off+4] == bytes(4), "source edge")
            if isinstance(address, int):
                require(rel[dest] == address, "target GOT")
            bindings.append(dict(offset=off, symbol=label, destination=hex(dest), resolved=address))
        result = compare_pair(start, target, code, masks)
        for i in range(len(target)):
            modified = bytearray(target)
            modified[i] ^= 1
            try:
                compare_pair(start, modified, code, masks)
            except ValueError:
                continue
            raise ValueError(f"mutation accepted at {start+i:#x}")
        rows.append(dict(start=start, end=end, role=role, symbol=name, source_offset=len(bodies),
                         source_body_sha256=sha(code), target_body_sha256=sha(target), target_hex=target.hex(),
                         relocations=masks, bindings=bindings, comparison=result))
        bodies.extend(code)
    gaps = []
    for va, live in [(0x4e33ef0, hub), (0x543e5b0, fold), (0x4ea2a00, quick)]:
        name, code, masks, _ = function(live)
        target = at(image, va, image.exact_fde(va)[1]-va)
        result = compare(code, target, masks) if len(code) == len(target) else None
        require(not result or not result["relocation_qualified"], "review newly matching helper")
        gaps.append(dict(start=va, symbol=name, source_hex=code.hex(), target_hex=target.hex(),
                         relocations=masks, comparison=result))
    windows = [dict(start=r["start"], end=r["end"]) for r in rows]
    return dict(target_sha256=SHA256, records=rows, windows=windows,
                rechecked_helpers=checked, unmatched=gaps), bodies.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, raw = build(args.binary)
    for name, contents in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", raw)]:
        path = HERE / name
        if args.write:
            path.write_text(contents)
        require(path.read_text() == contents, name)
    for row in report["records"]:
        print(hex(row["start"]), row["role"], row["end"]-row["start"],
              "raw equal", row["comparison"]["raw_equal_bytes"], "relocations", len(row["relocations"]))
    print(SHA256, "6 helpers rechecked, 1806 changes rejected, 3 gaps retained")
