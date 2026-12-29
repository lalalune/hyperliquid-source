"""RE-002 #3929. Resolve the five complete Chrono formatting copies from outside evidence."""
from collections import defaultdict
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DAILY = ITEMS / "RE-001-node115-foundation-daily-liner"
LINER = ITEMS / "RE-001-node115-foundation-liner"
WAVE = ITEMS / "RE-002-node115-chrono-uint-wave18-census"
FMT, DISPLAY, DROP, WRITER, OFFSET = 0x150e1d0, 0x1500960, 0x150c540, 0x14fc980, 0x14ccb40


def inputs():
    daily = json.loads((DAILY / "records.json").read_bytes())
    liner = json.loads((LINER / "records.json").read_bytes())
    require(daily["target_sha256"] == SHA, "daily input")
    sources = {}
    for folder, report, wanted in ((DAILY, daily, {FMT, DROP, WRITER}), (LINER, liner, {DISPLAY})):
        code = bytes.fromhex((folder / "rebuilt.hex").read_text(encoding="utf-8"))
        for row in report["records"]:
            a = row["start"]
            if a in wanted:
                p = row["source_offset"]
                sources[a] = (code[p:p+row["end"]-a], row)
    offset = next(r for r in daily["rechecked"] if r["start"] == OFFSET)
    sources[OFFSET] = ((WAVE / "bodies.bin").read_bytes()[555:555+1791], offset)
    wave2 = ITEMS / "RE-002-node115-thinlto-wave2-census"
    alt = json.loads((wave2 / "census.json").read_bytes())["records"][520]
    sources["alternate"] = ((wave2 / "bodies.bin").read_bytes()[252113:252113+1791], alt)
    for code, row in sources.values():
        require(digest(code) == row["source_body_sha256"] and all(
            code[f["offset"]:f["offset"]+4] == bytes(4) for f in row["relocations"]), "compiler body")
    return daily["data"], sources


def placed(source, a, dests):
    code, row = source
    result = bytearray(code)
    for field, dest in zip(row["relocations"], dests, strict=True):
        i = field["offset"]
        struct.pack_into("<i", result, i, dest + field["addend"] - (a+i))
    return result


def references(source, a, raw):
    code, row = source
    if compare(code, raw, row["relocations"])["relocation_qualified"]:
        return [a+f["offset"]+struct.unpack_from("<i", raw, f["offset"])[0]-f["addend"]
                for f in row["relocations"]]


def jump_table(ro, base, targets, prior):
    # For each possible table base B, the first signed entry plus B must
    # land on the corresponding basic block. Check every other entry too.
    offsets = [x+0x465730-FMT for i, x in prior["jumps"]["signed_offsets"]]
    require(len(offsets) == 67 and all(0 <= x < 14641 for x in offsets), "jump geometry")
    lookup = {a+offsets[0]: a for a in targets}
    found = {}
    for i, (disp,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        b = base + 4*i
        a = lookup.get(b+disp)
        if a and ro[4*i:4*i+268] == struct.pack("<67i", *(a+x-b for x in offsets)):
            require(a not in found, "ambiguous jump table")
            found[a] = b
    require(found.keys() == set(targets), "incomplete dispatch")
    return found


def calendars(ro, base, rel, read, prior):
    result = []
    for a, first in sorted(rel.items()):
        if not base <= first < base+len(ro) or ro[first-base:first-base+6] != b"SunMon":
            continue
        if rel.get(a+16) != first+3:
            continue
        addresses = {}
        for old in (0x63fc3a0, 0x63fc410, 0x63fc518, 0x63fc5f0):
            p = a + old - 0x63fc3a0
            addresses[old] = p
            for i, (_, name) in enumerate(prior[hex(old)]):
                q = p+16*i
                require(read(rel[q], len(name)) == name.encode() and
                        read(q+8, 8) == struct.pack("<Q", len(name)), "calendar slice")
        for old in (0x63fc388, 0x63fc4d0, 0x63fc4e8, 0x63fc500, 0x63fc5d8):
            p = a + old - 0x63fc3a0
            suffix, line, col = prior[hex(old)]
            n, l, c = struct.unpack("<QII", read(p+8, 16))
            require(0 < n <= 256 and read(rel[p], n).endswith(("/chrono/"+suffix).encode())
                    and (l, c) == (line, col), "Location")
            addresses[old] = p
        for old in (0x465c95, 0x465fab, 0x465fb5, 0x465fbf, 0x466012, 0x466014, 0x466016):
            data = bytes.fromhex(prior[hex(old)])
            # Long date table precedes Sun. Short format literals follow.
            i = first-base
            pos = ro.rfind(data, 0, i) if old < 0x465f72 else ro.find(data, i)
            require(pos >= 0 and abs(pos-i) < 1024, "literal absent")
            addresses[old] = base+pos
        result.append(addresses)
    require(len(result) == 6, "calendar count")
    return result


def nearest(addresses, origin):
    ranked = sorted((abs(x-origin), x) for x in addresses)
    require(ranked and (len(ranked) == 1 or ranked[0][0] != ranked[1][0]), "ambiguous nearest")
    return ranked[0][1]


def plans(data, frames, sources, prior):
    secs = {s["name"]: s for s in sections(data)}
    targets = sorted(a for a, f in frames.items() if f["end"]-a == len(sources[FMT][0]))
    require(len(targets) == 6 and targets[0] == FMT, "formatter count")

    def read(a, n):
        for name in (".rodata", ".data.rel.ro", ".text", ".rela.dyn"):
            s = secs[name]
            if 0 <= a-s["address"] <= s["size"]-n:
                if name == ".text":
                    require(all(a+n <= x or a >= frames[x]["end"] for x in targets), "formatter read")
                i = a - s["address"] + s["offset"]
                return data[i:i+n]
        raise ValueError("unmapped address")

    base = secs[".rodata"]["address"]
    ro = read(base, secs[".rodata"]["size"])
    rela = secs[".rela.dyn"]
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if t == 8}
    tables = jump_table(ro, base, targets, prior)
    labels = calendars(ro, base, rel, read, prior)
    offsets, writers = {}, defaultdict(dict)
    helpers = {DISPLAY: [], DROP: []}
    by_length = defaultdict(list)
    for a, f in frames.items():
        by_length[f["end"]-a].append(a)
    for helper, slot in ((DISPLAY, 0x64df720), (DROP, 0x64df4a0)):
        src = sources[helper]
        n = len(src[0])
        for a in by_length[n]:
            if placed(src, a, [slot]) == read(a, n):
                helpers[helper].append(a)
    for a in by_length[1791]:
        key = OFFSET
        refs = references(sources[key], a, read(a, 1791))
        if not refs:
            key = "alternate"
            refs = references(sources[key], a, read(a, 1791))
        if refs:
            calls = [v for f, v in zip(sources[key][1]["relocations"], refs, strict=True) if f["kind"] == 4]
            require(len(calls) == 14 and len(set(calls)) == 1 and calls[0] in frames, "reserve disagreement")
            offsets[a] = calls[0]
    require(len(offsets) == 6, "OffsetFormat census")
    for v, drop in rel.items():
        if not 0 <= v-secs[".data.rel.ro"]["address"] <= secs[".data.rel.ro"]["size"]-48:
            continue
        char = rel.get(v+32)
        if (drop not in frames or char not in frames or frames[char]["end"]-char != 270
                or rel.get(v+24) not in frames or rel.get(v+40) not in frames):
            continue
        if read(v+8, 16) != struct.pack("<QQ", 24, 8):
            continue
        refs = references(sources[WRITER], char, read(char, 270))
        if refs and refs[0] in offsets.values():
            writers[refs[0]][v] = [drop, rel[v+24], char, rel[v+40]]
    result = {}
    for a, other, mapping in zip(targets, sorted(offsets), labels, strict=True):
        reserve = offsets[other]
        group = writers[reserve]
        ranked = sorted((abs(d-f), v) for v, (d, _, _, f) in group.items())
        require(ranked and (len(ranked) == 1 or ranked[0][0] < ranked[1][0]), "ambiguous writer")
        table = ranked[0][1]
        display = nearest(helpers[DISPLAY], group[table][3])
        drop = nearest(helpers[DROP], a)
        mapping.update({0x465730: tables[a], 0x63fc0b0: table, 0x14cac50: reserve,
                        OFFSET: other, DISPLAY: display, DROP: drop})
        refs = []
        for field in sources[FMT][1]["bindings"]:
            sym = field["destination"]-4-field["addend"]
            refs.append(mapping.get(sym, sym))
        result[a] = dict(mapping=mapping, writers=group, destinations=refs)
    return result


def check(source, a, predictions, raw):
    body = placed(source, a, predictions)
    require(body == raw, f"unmasked comparison {a:#x}")
    shifted = placed(source, a, [v+8 for v in predictions])
    for f in source[1]["relocations"]:
        i = f["offset"]
        require(body[i:i+4] != shifted[i:i+4], "shift control")
    return body


def replay():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "capture")
    frames = {f["start"]: f for f in fde_extents(data)[1] if f["section"] == ".text"}
    text = next(s for s in sections(data) if s["name"] == ".text")
    prior, sources = inputs()
    frozen = plans(data, frames, sources, prior)
    code, records = bytearray(), []
    for a, prediction in frozen.items():
        mapping = prediction["mapping"]
        for key, address, refs in ((FMT, a, prediction["destinations"]),
                                   (DROP, mapping[DROP], [0x64df4a0]),
                                   (DISPLAY, mapping[DISPLAY], [0x64df720])):
            n = frames[address]["end"] - address
            p = text["offset"] + address - text["address"]
            target = data[p:p+n]
            body = check(sources[key], address, refs, target)
            if a == FMT:
                continue
            records.append(dict(start=address, end=address+n, fde=frames[address]["fde"], parent=a,
                                source_key=key, source_offset=len(code), source_body_sha256=digest(body),
                                target_body_sha256=digest(target), destinations=refs,
                                before=compare(sources[key][0], target, sources[key][1]["relocations"]),
                                after=compare(body, target, [])))
            code.extend(body)
    for row in records:
        if row["source_key"] == FMT:
            row["id"] = f'node115-i3929-cdf-{row["start"]:x}'
    return bytes(code), dict(target_sha256=SHA, plans=frozen, records=records)


if __name__ == "__main__":
    code, result = replay()
    print(SHA, len(result["plans"]), "formatter plans including original control")
    for record in result["records"]:
        print(hex(record["start"]), record["before"]["raw_equal_bytes"], "->",
              record["after"]["raw_equal_bytes"], "exact,", len(record["destinations"]), "shift controls")
    for name, value in (("placed.bin", code),
                        ("comparison.json", json.dumps(result, separators=(",", ":")).encode()+b"\n")):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(value)
        require((HERE / name).read_bytes() == value, name)
        print(digest(value), name)
