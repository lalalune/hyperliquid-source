"""RE-002 #3929 · Compare HeaderMap growth and its cleanup calls against #115."""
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
CENSUS = ITEMS / "RE-002-i3929-http-h2-hyper-tls-census"


def extract(folder):
    from elftools.elf.elffile import ELFFile
    result = {}
    for path in folder.glob("probe.probe.*.rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for s in obj.iter_sections():
                if not s.name.startswith(".text."):
                    continue
                tag = next((name for pattern, name in (
                    ("try_reserve_one", "reserve"), ("hash_elem_using", "hash"),
                    ("try_grow", "grow"), ("Bucket$LT$http", "bucket"),
                    ("alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop", "vec")
                ) if pattern in s.name), None)
                if not tag or (tag == "vec" and s["sh_size"] != 180):
                    continue
                fields = []
                rel = obj.get_section_by_name(".rela"+s.name)
                for f in rel.iter_relocations():
                    i, k = f["r_offset"], f["r_info_type"]
                    require(f["r_addend"] == -4 and k in (2, 4, 9, 22)
                            and s.data()[i:i+4] == bytes(4), "unexpected compiler field")
                    field = dict(offset=i, kind=k, addend=-4)
                    if k == 22:
                        field["relaxation"] = "gottpoff-ie-le"
                    fields.append(field)
                entry = dict(hex=s.data().hex(), fields=fields)
                require(result.setdefault(tag, entry) == entry, "distinct builds")
    require(result.keys() == {"reserve", "vec", "bucket", "grow", "hash"}, "compiler sections")
    return result


def decode(raw, a, i):
    return a+i+4+struct.unpack_from("<i", raw, i)[0]


def place(template, a, bindings):
    body = bytearray.fromhex(template["hex"])
    for f in template["fields"]:
        i = f["offset"]
        if f["kind"] == 22:
            rex, op, mod = body[i-3:i]
            reg = (mod >> 3) & 7
            require((mod & 199) == 5 and (rex, op) in ((76, 139), (72, 3)), "TLS form")
            body[i-3:i] = bytes((73, 199, 192+reg) if op == 139 else (72, 141, 128+reg*9))
            value = bindings[i]
        else:
            value = bindings[i] - (a+i+4)
        struct.pack_into("<i", body, i, value)
    return bytes(body)


def plan(compiler, frames, capture, locations):
    matches = {}
    for tag in ("hash", "grow", "vec", "bucket"):
        raw = bytes.fromhex(compiler[tag]["hex"])
        matches[tag] = sorted(a for a, f in frames.items() if f["end"]-a == len(raw) and
                              compare(raw, capture(a), compiler[tag]["fields"])["relocation_qualified"])
    require([len(matches[k]) for k in ("hash", "grow", "vec", "bucket")] == [9, 9, 8, 23], "hit counts")
    doc = json.loads((CENSUS / "census.json").read_bytes())
    reserve = compiler["reserve"]
    rows = [r for r in doc["records"] if r["crate"] == "http"]
    callers = sorted(r["start"] for r in rows)
    require(doc["target_sha256"] == NODE and len(callers) == 7 and all(
        r["source_body_sha256"] == digest(bytes.fromhex(reserve["hex"])) and
        r["end"] == frames[r["start"]]["end"] and
        r["relocations"] == [dict(f, width=4) for f in reserve["fields"]] for r in rows), "census")
    anchor = callers[0]
    witness = capture(anchor)
    require(compare(bytes.fromhex(reserve["hex"]), witness, reserve["fields"])["relocation_qualified"],
            "witness")
    shared = {}
    for f in reserve["fields"]:
        i = f["offset"]
        if i not in (73, 124, 395, 736, 833):
            shared[i] = (struct.unpack_from("<i", witness, i)[0] if f["kind"] == 22
                         else decode(witness, anchor, i))
    def sites(line, col):
        return sorted(a for a, (p, l, c) in locations.items()
                      if p.endswith("/http-0.2.12/src/header/map.rs") and (l, c) == (line, col))
    # Pair the two Location records in the same data cluster.
    pairs = [(x, y) for x in sites(1703, 31) for y in sites(2206, 13) if y-x in (504, 528)]
    require(len(pairs) == len(callers), "Location pairs")
    plans = []
    for a, (left, right), v in zip(callers, pairs, matches["vec"][:-1], strict=True):
        if a == anchor:
            continue
        dests = dict(shared)
        dests.update({73: left, 833: right, 736: v, 124: min(x for x in matches["grow"] if x > a),
                      395: max(x for x in matches["hash"] if x < a)})
        plans.append((a, "reserve", dests))
    bucket = matches["bucket"][0]
    unwind = decode(capture(bucket), bucket, 92)
    panic = decode(capture(bucket), bucket, 98)
    require(unwind == shared[927], "unwind anchor")
    for a in matches["vec"]:
        b = max(x for x in matches["bucket"] if x < a)
        plans.append((a, "vec", {132: panic, 157: b, 170: unwind, 176: panic}))
    plans.append((matches["bucket"][-1], "bucket", {92: unwind, 98: panic}))
    return plans, matches, [anchor, bucket]


def replay(compiler):
    data, secs, frames, capture = copies["image"]()
    locations = copies["scan"]["locations"](data, secs)
    plans, matches, witnesses = plan(compiler, frames, capture, locations)
    rows, code = [], bytearray()
    for a, tag, dests in plans:
        t = compiler[tag]
        linked = place(t, a, dests)
        target = capture(a)
        before = compare(bytes.fromhex(t["hex"]), target, t["fields"])
        require(linked == target and a not in witnesses, f"placement {a:#x}")
        for i in dests:
            require(place(t, a, dests | {i: dests[i]+8}) != target, "shift")
        ident = ("node115-i3929-h2-" if tag == "reserve" else "node115-deps-wave-http-")+f"{a:x}"
        rows.append(dict(id=ident, start=a, end=a+len(linked), fde=frames[a]["fde"], tag=tag,
                         before=before, after=compare(linked, target, []), bindings=dests,
                         source_offset=len(code), source_body_sha256=digest(linked),
                         target_body_sha256=digest(target)))
        code.extend(linked)
    return bytes(code), dict(target_sha256=NODE, witnesses=witnesses, candidates=matches, records=rows)


if __name__ == "__main__":
    path = HERE / "compiler.json"
    if "--built" in sys.argv:
        new = extract(Path(sys.argv[2]))
        if "--write" in sys.argv:
            path.write_text(json.dumps(new, indent=2)+"\n", encoding="utf-8")
        require(json.loads(path.read_bytes()) == new, "compiler replay")
    code, report = replay(json.loads(path.read_bytes()))
    for r in report["records"]:
        print(hex(r["start"]), r["tag"], r["before"]["raw_equal_bytes"], "->", r["end"]-r["start"])
    for name, value in [("placed.bin", code), ("comparison.json", (json.dumps(report, indent=2)+"\n").encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(value)
        require((HERE / name).read_bytes() == value, name)
        print(digest(value), name)
