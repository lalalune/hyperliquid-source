"""Static placement of three-way liquidation selector siblings, RE-010 #3924."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import unwind_compare_115 as uc

STARTS = {"timed": 0x523f7f0, "recording": 0x523ff20}
SIZE = 1829
DIFFERENCES = [0x5f2, 0x5f4, 0x5f7, 0x5f9]
SITES = {
    102: (9, "13asset_46aac00"), 164: (4, "6insert"),
    1404: (9, "13asset_46aac00"), 1468: (4, "6insert"),
    1695: (4, "4drop"), 1809: (4, "4drop"),
    1817: (4, "_Unwind_Resume"), 1823: (9, "panic_in_cleanup"),
    **{pos: (2, "anon.") for pos in (1735, 1750, 1765, 1780)},
    **{pos: (9, "unwrap_failed") for pos in (1741, 1756, 1771, 1786)},
}


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, why):
    if not ok:
        raise ValueError(why)


def plain(data):
    return json.loads(json.dumps(data, default=bytes.hex))


def digest(data):
    return sha256(data).hexdigest()


def extract(directory):
    matches = []
    for path in directory.glob("*.rcgu.o"):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("9liquidate17h" in n for n in names):
                continue
            need(pos == 0 and size == SIZE, "object extent")
            fields = []
            for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                label, _, section, _, _ = obj.syms[idx]
                symbol = obj.text(label) or obj.section_name(section)
                k, role = SITES[off]
                need(role in symbol and k == kind and add == -4, "compiler role")
                fields.append([off, kind, add, role])
            need([r[0] for r in fields] == sorted(SITES), "compiler field count")
            matches.append((obj.body(sec, 0, SIZE)[0], fields, plain(obj.frame(sec, 0))))
    result, = matches
    return result


def compare(layout, raw, fields, frame, image, control=False):
    start = STARTS[layout]
    peer, = [s for s in STARTS.values() if s != start]
    need(len(raw) == SIZE and image.fdes[start]["end"] == start+SIZE, "extent")
    need(fields == [[p, SITES[p][0], -4, SITES[p][1]] for p in sorted(SITES)], "field list")
    other = image.body(peer, SIZE)
    output, dests = bytearray(raw), []
    for pos, kind, add, role in fields:
        need(raw[pos:pos+4] == bytes(4), "placeholder")
        dest = peer + pos + struct.unpack_from("<i", other, pos)[0] - add
        if kind == 4:
            need(raw[pos-1] == 0xe8 and (dest in image.fdes or role == "_Unwind_Resume"), "direct")
        elif kind == 9:
            need(raw[pos-2:pos] == b"\xff\x15" and dest in image.slots, "indirect")
        else:
            need(raw[pos-3:pos] == b"\x48\x8d\x3d", "location")
        struct.pack_into("<i", output, pos, dest+add-start-pos)
        dests.append(dest)
    target = image.body(start, SIZE)
    diff = [i for i, (x, y) in enumerate(zip(output, target)) if x != y]
    need(diff == ([0x3ae, 0x3b3] if control else []) + DIFFERENCES, "difference offsets")
    need(raw[0x5f0:0x5fa] == bytes.fromhex("488b4c2430488b442428") and
         target[0x5f0:0x5fa] == bytes.fromhex("488b442428488b4c2430"), "reload order")
    expected = plain(image.frame(start))
    need(set(frame) == {"start", "range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters"}
         and all(value == expected[key] for key, value in frame.items() if key != "start"), "unwind")
    return dict(start=start, source_sha256=digest(raw), target_sha256=digest(target), peer=peer,
                placed_sha256=digest(output), field_destinations=dests, differing_offsets=diff,
                raw_equal=sum(x == y for x, y in zip(raw, target)), placed_equal=SIZE-len(diff),
                source_fields=fields, object_frame=frame)


def report(objects, image):
    rows, blob = [], bytearray()
    for layout, control, obj in objects:
        raw, fields, frame = obj
        row = compare(layout, raw, fields, frame, image, control)
        rows.append(dict(layout=layout, control=control, offset=len(blob), end=row["start"] + SIZE,
                         source_offset=len(blob), source_body_sha256=row["source_sha256"],
                         relocations=[dict(offset=o, kind=k, addend=a, role=r)
                                      for o, k, a, r in row["source_fields"]], **row))
        blob.extend(raw)
    need([(r["layout"], r["control"]) for r in rows] == [(k, x) for k in STARTS for x in (False, True)],
         "object order")
    return bytes(blob), dict(target_sha256=uc.SHA256, records=rows)


def stored():
    blob = (HERE/"objects.bin").read_bytes()
    doc = json.loads((HERE/"records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_223_0204)
    objects = [(r["layout"], r["control"], (blob[r["offset"]:r["offset"]+SIZE],
                r["source_fields"], r["object_frame"])) for r in doc["records"]]
    return blob, doc, objects


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    blob, doc, objects = stored()
    if args.rebuild:
        from build import compile_objects
        objects = compile_objects(extract)
    need(report(objects, uc.load_target()) == (blob, doc), "replay")
    print("Two 1829-byte selectors, 16 peer placements each, 4 fixed differences each; neither qualifies as a match")
