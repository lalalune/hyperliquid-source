"""RE-002 #3929. Resolve rust-core drop glue by a pinned, independent allocator binding."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require

copies = runpy.run_path(str(ITEMS / "RE-002-node115-deps-wave-copies/replay.py"))
NODE = copies["NODE"]
BASE = "8ea6a8e3d535c500f8c439734295d976fa79e51a94e04123f636f058dc6643b7"
BINDINGS = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"


def extract(folder):
    from elftools.elf.elffile import ELFFile
    result = {}
    for path in sorted(folder.glob("probe.probe.*.rcgu.o")):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for s in obj.iter_sections():
                if not s.name.startswith(".text._ZN4core3ptr") or "drop_in_place" not in s.name:
                    continue
                rel = obj.get_section_by_name(".rela" + s.name)
                if rel is None:
                    continue
                symbols = obj.get_section(rel["sh_link"])
                fields = [dict(offset=f["r_offset"], kind=f["r_info_type"], addend=f["r_addend"],
                               symbol=symbols.get_symbol(f["r_info_sym"]).name)
                          for f in rel.iter_relocations()]
                if fields and all(f["symbol"] == "_rjem_je_sdallocx" for f in fields):
                    entry = dict(hex=s.data().hex(), fields=fields)
                    require(result.setdefault(s.name, entry) == entry, "conflicting compiler sections")
    require(result, "missing compiler sections")
    return result


def binding(data, secs, frames):
    raw = (ITEMS / "RE-002-node115-thinlto-external-slots-link/bindings.json").read_bytes()
    require(digest(raw) == BINDINGS, "allocator bindings")
    doc = json.loads(raw)
    slot, = [addr for k, name, addr in doc["bindings"] if (k, name) == (9, "_rjem_sdallocx")]
    callee = doc["allocator"]["_rjem_sdallocx"]
    rel = secs[".rela.dyn"]
    rows = struct.iter_unpack("<QQq", data[rel["offset"]:rel["offset"] + rel["size"]])
    got = secs[".got"]
    require(got["address"] <= slot <= got["address"] + got["size"] - 8 and slot % 8 == 0
            and [(info, dest) for p, info, dest in rows if p == slot] == [(8, callee)]
            and callee in frames, "sized release slot")
    return slot, callee


def place(entry, start, slot):
    body = bytearray.fromhex(entry["hex"])
    end = 0
    require(entry["fields"], "missing relocation")
    for f in entry["fields"]:
        i = f["offset"]
        require(f["kind"] == 9 and f["addend"] == -4 and f["symbol"] == "_rjem_je_sdallocx"
                and end <= i and body[i:i + 4] == bytes(4), "invalid GOTPCREL")
        struct.pack_into("<i", body, i, slot - (start + i + 4))
        end = i + 4
    return bytes(body)


def discover(compiler, base, slot, frames, capture):
    require(digest(base) == BASE, "base identity")
    intervals = sorted((w["start"], w["end"]) for w in json.loads(base)["windows"])
    by_size = defaultdict(list)
    for a, frame in frames.items():
        b = frame["end"]
        i = bisect_left(intervals, (b,))
        if not i or intervals[i - 1][1] <= a:
            by_size[b - a].append(a)
    selected, hits = {}, {}
    for name, entry in sorted(compiler.items()):
        n = len(entry["hex"]) // 2
        for a in by_size[n]:
            if place(entry, a, slot) == capture(a):
                require(a not in hits, "ambiguous compiler sections")
                hits[a] = name
                selected[name] = entry
    return dict(base=BASE, scanned_sections=len(compiler), sections=selected, hits=sorted(hits.items()))


def replay(selection, slot, callee, frames, capture):
    code, records = bytearray(), []
    require(selection["base"] == BASE, "base selection")
    end = 0
    for a, name in selection["hits"]:
        entry = selection["sections"][name]
        src = bytes.fromhex(entry["hex"])
        body = place(entry, a, slot)
        require(end <= a and a in frames and frames[a]["end"] == a + len(body), "FDE extent")
        end = frames[a]["end"]
        target = capture(a)
        before = compare(src, target, entry["fields"])
        require(body == target and before["relocation_qualified"] and not before["raw_equal"], "comparison")
        for f in entry["fields"]:
            i = f["offset"]
            shifted = place(entry, a, slot + 8)
            require(shifted[i:i + 4] != target[i:i + 4], "shifted slot")
        records.append(dict(start=a, end=end, fde=frames[a]["fde"], source_offset=len(code),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            before_equal=before["raw_equal_bytes"], differences=before["raw_difference_offsets"]))
        code.extend(body)
    return bytes(code), dict(target_sha256=NODE, bindings_sha256=BINDINGS, slot=slot, callee=callee,
                             records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--built", type=Path)
    parser.add_argument("--base", type=Path)
    args = parser.parse_args()
    data, secs, frames, capture = copies["image"]()
    slot, callee = binding(data, secs, frames)
    path = HERE / "compiler.json"
    if args.base:
        selected = discover(extract(args.built), args.base.read_bytes(), slot, frames, capture)
        path.write_bytes(copies["encode"](selected))
    selection = json.loads(path.read_bytes())
    if args.built:
        compiled = extract(args.built)
        require(len(compiled) == selection["scanned_sections"]
                and all(compiled[k] == v for k, v in selection["sections"].items()), "compiler replay")
    code, report = replay(selection, slot, callee, frames, capture)
    for name, value in (("placed.bin", code), ("comparison.json", copies["encode"](report))):
        if args.base:
            (HERE / name).write_bytes(value)
        require((HERE / name).read_bytes() == value, name)
        print(digest(value), name)
    print(NODE, hex(slot), "->", hex(callee))
    print(selection["scanned_sections"], "sections,", len(selection["sections"]), "matched shapes,",
          len(report["records"]), "exact FDEs")
    print(sum(r["before_equal"] for r in report["records"]), "->", len(code), "unmasked equal bytes")
    print(sum(len(selection["sections"][name]["fields"]) for a, name in selection["hits"]), "shift controls")
