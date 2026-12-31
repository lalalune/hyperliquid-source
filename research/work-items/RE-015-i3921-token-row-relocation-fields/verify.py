"""#3921 token row step. Predict all fields with the step's code withheld."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-015-i3921-token-rows-next-229b520-115"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x229b520, 0x229b755


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    blob = (SOURCE / "bodies.bin").read_bytes()
    models = json.loads((SOURCE / "records.json").read_bytes())["models"]
    result = []
    offset = 0
    for m, size, count in zip(models, [565, 773, 730, 105], [17, 25, 6, 7], strict=True):
        raw = blob[offset:offset+size]
        require(m["source_offset"] == offset and m["bytes"] == size and
                digest(raw) == m["body_sha256"], "compiler slice")
        offset += size
        # Keep compiler fields and location contents, excluding observed slots and targets.
        fields = [(r["offset"], r["kind"], r["addend"], r["symbol"], r.get("object"))
                  for r in m["fields"]]
        require(len(fields) == count, "relocation count")
        end = 0
        for pos, kind, add, _, _ in fields:
            require(pos >= end and kind in (2, 4, 9) and add == -4
                    and raw[pos:pos+4] == bytes(4), "relocation")
            end = pos+4
        result.append((raw, fields))
    require(offset == len(blob), "trailing body bytes")
    return result


def held_out(image):
    text = image.secs[".text"]
    at = image._offset(".text", START)
    copy = bytearray(image.data[text["offset"]:at])
    copy += bytes(END-START)
    copy += image.data[at+END-START:text["offset"]+text["size"]]
    return copy


def relative(data, pos, base):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def helper_candidates(image, text, model):
    raw, fields = model
    base = image.secs[".text"]["address"]
    skip = {pos+i for pos, *_ in fields for i in range(4)}
    matches = []
    for addr, frame in image.fdes.items():
        if frame["end"]-addr != len(raw) or not (frame["end"] <= START or addr >= END):
            continue
        body = text[addr-base:frame["end"]-base]
        if all(x == y or i in skip for i, (x, y) in enumerate(zip(body, raw, strict=True))):
            matches.append(addr)
    return sorted(matches, key=lambda a: abs(a - START))


def helper_edges(image, text, helpers):
    base = image.secs[".text"]["address"]
    groups = [helper_candidates(image, text, model) for model in helpers]
    require(list(map(len, groups)) == [7, 3, 2], "helper candidates")
    clone, release, reply = [group[0] for group in groups]
    slots = {}
    for addr, (_, fields) in zip((clone, release, reply), helpers):
        for pos, kind, _, name, _ in fields:
            dest = relative(text, addr-base+pos, base)
            if name in ("_rjem_malloc", "_rjem_sdallocx", "_Unwind_Resume"):
                require(slots.setdefault(name, dest) == dest, "helper disagreement")
            elif kind == 4:
                want = clone if "clone_subtree" in name else release
                require(dest == want, "set helper edges")
    for key in ("_rjem_malloc", "_rjem_sdallocx"):
        require(int(image.slots[slots[key]], 16) in image.fdes, "allocator slot")
    return slots, groups


def imports(image, slots):
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    def locate(section, role, kind):
        s = image.secs[section]
        table = image.data[s["offset"]:s["offset"]+s["size"]]
        address, = [a for a, info, add in struct.iter_unpack("<QQq", table)
                    if info & 0xffffffff == kind and not add and symbols[info >> 32][0] == role]
        return address

    slots["memcpy"] = locate(".rela.dyn", "memcpy", 6)
    thunk = slots["_Unwind_Resume"]
    at = image._offset(".plt", thunk)
    code = image.data[at:at+6]
    require(code[:2] == b"\xff\x25" and relative(code, 2, thunk) ==
            locate(".rela.plt", "_Unwind_Resume", 7), "unwind PLT")


def library(image, fields, slots):
    windows = [r for shard in ("dep-rust-core-01", "dep-rust-alloc-01")
               for r in json.loads((ROOT / f"research/byte-windows/{shard}.json").read_bytes())["windows"]
               if r["target"] == "node115"]
    for name in {name for _, kind, _, name, _ in fields if kind == 9 and name.startswith("_R")}:
        row, = [r for r in windows if r["label"].endswith(" " + name)]
        addr = row["start"]
        require(addr != START and image.fdes[addr]["end"] == row["end"] and
                row["source"]["body_sha256"] == row["target_body_sha256"] ==
                digest(image.body(addr, row["end"]-addr)), "library helper")
        slots[name], = [s for s, d in image.slots.items() if d == hex(addr)]


def location(image, text, value, unwrap):
    ro = image.secs[".rodata"]
    source = value["file"].encode()
    literals = {hex(ro["address"] + m.start()) for m in re.finditer(
        re.escape(source), image.data[ro["offset"]:ro["offset"]+ro["size"]])}
    locations = []
    for addr, pointer in image.slots.items():
        if pointer not in literals:
            continue
        at = image._offset(".data.rel.ro", addr)
        if struct.unpack_from("<QII", image.data, at+8) == (len(source), value["line"], value["column"]):
            locations.append(addr)
    base = image.secs[".text"]["address"]
    sites = []
    for m in re.finditer(b"\x48\x8d\x3d....\xff\x15", text, re.DOTALL):
        if m.end()+4 > len(text) or relative(text, m.end(), base) != unwrap:
            continue
        destination = relative(text, m.start()+3, base)
        if destination in locations:
            sites.append((base + m.start(), destination))
    require(len(locations) == 8 and sites, "location peers")
    return min(sites, key=lambda s: abs(s[0]-START)), len(sites)


def predict(image, cases):
    raw, fields = cases[0]
    text = held_out(image)
    slots, groups = helper_edges(image, text, cases[1:])
    require(len(fields) == 17, "step fields")
    imports(image, slots)
    library(image, fields, slots)
    unwrap, = [x for name, x in slots.items() if "13unwrap_failed" in name]
    locations = [v for _, kind, _, _, v in fields if kind == 2]
    require(len(locations) == 2 and locations[0] == locations[1], "location agreement")
    (site, loc), count = location(image, text, locations[0], unwrap)
    output, rows = bytearray(raw), []
    for pos, kind, add, name, _ in fields:
        if kind == 2:
            dest = loc
        elif kind == 4 and "clone_subtree" in name:
            dest = groups[0][0]
        elif kind == 4 and "4Drop4drop" in name:
            dest = groups[1][0]
        else:
            dest = slots[name]
        struct.pack_into("<i", output, pos, dest + add - START - pos)
        rows.append(dict(offset=pos, kind=kind, destination=hex(dest)))
    return bytes(output), dict(fields=rows, helper_candidates=groups, location_peer=hex(site), sites=count)


def calculate(image):
    cases = inputs()
    linked, result = predict(image, cases)
    require(image.fdes[START]["end"] == END and image.body(START, END-START) == linked, "step bytes")
    raw = cases[0][0]
    return linked, dict(result, target_sha256=uc.SHA256, start=START, end=END,
                        source_sha256=digest(raw), linked_sha256=digest(linked),
                        raw_before=sum(x == y for x, y in zip(raw, linked)), raw_after=len(linked))


if __name__ == "__main__":
    linked, row = calculate(uc.load_target())
    require((HERE/"placed.bin").read_bytes() == linked, "placed body")
    require(json.loads((HERE/"records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_219_0004) == row, "report")
    print("Token row: 17 predicted fields, 500 -> 565/565 raw equal")
