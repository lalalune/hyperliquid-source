"""Predict where the masked operands of the exchange RE-002 reader bodies point in node #115.

symbols.json holds what the compiler says each operand refers to. Destinations are found by that
content, by earlier link packets, and by functions outside this packet. All predictions are fixed
before any operand of a window in this packet is compared. Nothing captured is executed.
"""
import argparse
import collections
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SPEC = importlib.util.spec_from_file_location("visitor_links_rebuild",
                                              HERE.parent / "RE-007-alt-serde-visitor-links/rebuild.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
compare, digest, require = BASE.compare, BASE.digest, BASE.require
USES = (rb"[\xe8\xe9]", rb"[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
KINDS = ("code", "pool", "bytes", "jump", "table", "object", "location", "unresolved")
SOURCE = re.compile(rb"^.*/([^/]+?)(?:-\d[^/]*)?/(src/[^\0]+\.rs)$")


class Linker(BASE.Linker):
    def prepare(self):
        earlier = BASE.Linker(self.image, *BASE.inputs())
        earlier.prepare()
        self.pools = earlier.pools
        own, wanted = set(), set()
        for row in self.symbols["windows"]:
            start = self.windows[row["id"]]["start"]
            for field in row["fields"]:
                choices = self.candidates(field, start)
                if "jump" in field and len(choices) == 1:
                    own.add((start, choices[0]))
                if len(choices) > 1:
                    wanted.update(choices)
        self.anchors = sorted(set(earlier.anchors) | own)
        self.inversions = sum(a[1] > b[1] for a, b in zip(self.anchors, self.anchors[1:]))
        self.users = collections.defaultdict(list)
        text, base = self.image.text, self.image.text_va
        for pattern in USES:
            for m in re.finditer(pattern, text):
                if m.end() + 4 <= len(text):
                    value = base + m.end() + 4 + int.from_bytes(text[m.end():m.end() + 4], "little", signed=True)
                    if value in wanted:
                        owner = self.image.fde(base + m.start())
                        if owner is not None and owner not in self.scope:
                            self.users[value].append(base + m.start())

    def locations(self):
        out, image = collections.defaultdict(list), self.image
        for slot, value in image.relative.items():
            if image.relro_va <= slot <= image.relro_va + len(image.relro) - 24:
                size, line, column = struct.unpack_from("<QII", image.relro, slot + 8 - image.relro_va)
                at = value - image.rodata_va
                if 4 < size < 300 and 0 <= at < len(image.rodata):
                    found = SOURCE.search(image.rodata[at:at + size])
                    if found:
                        out[found[1].decode(), found[2].decode(), line, column].append(slot)
        return out

    def objects(self, field):
        """Places in .data.rel.ro with the same plain bytes whose pointers name the same things."""
        image, raw = self.image, bytes.fromhex(field["object"])
        slots, out = [at for at, _ in field["pointers"]], []
        for place in BASE.positions(image.relro, raw, image.relro_va):
            if place % 8 or [x for x in range(0, len(raw), 8) if place + x in image.relative] != slots:
                continue
            if all(self.names(image.relative[place + at], what) for at, what in field["pointers"]):
                out.append(place)
        return out

    def names(self, value, what):
        if "bytes" in what:
            at, text = value - self.image.rodata_va, bytes.fromhex(what["bytes"])
            return 0 <= at and self.image.rodata[at:at + len(text)] == text
        return "body" in what and value in self.copies(what["body"])

    def candidates(self, field, start):
        if "location" in field:
            return self.cached("locations", self.locations).get(tuple(field["location"]), [])
        if "object" in field:
            return self.cached(("object", json.dumps([field["object"], field["pointers"]])), lambda: self.objects(field))
        return super().candidates(field, start)


def inputs():
    symbols = json.loads((HERE / "symbols.json").read_text(encoding="utf-8"))
    windows = json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]
    require([w["id"] for w in windows] == [r["id"] for r in symbols["windows"]], "Frozen inputs differ")
    for row in symbols["windows"]:
        row["fields"] = row["options"][0]["fields"]
    return symbols, windows


def relaxations(window):
    """Offset to named psABI TLS relaxation, from the relocation list the frozen window points at."""
    rows = json.loads((ROOT / window["relocations"]["path"]).read_text(encoding="utf-8"))
    for key in window["relocations"]["pointer"]:
        rows = rows[key]
    return {r["offset"]: r["relaxation"] for r in rows if "relaxation" in r}


def kind_of(field):
    return next(k for k in KINDS if k in field)


def predictions(image):
    """Every destination, without reading an operand of a window in this packet."""
    symbols, windows = inputs()
    linker = Linker(image, symbols, windows)
    linker.prepare()
    return linker, symbols, windows, [[linker.predict(f, w["start"]) for f in r["fields"]]
                                      for r, w in zip(symbols["windows"], windows, strict=True)]


def build(image=None):
    image = image or BASE.WITNESS.Image()
    linker, symbols, windows, plans = predictions(image)
    rules, unplaced = collections.defaultdict(collections.Counter), collections.Counter()
    records, refuted, output, cache = [], [], bytearray(), {}
    before = after = shifted = 0
    for row, window, plan in zip(symbols["windows"], windows, plans, strict=True):
        start, end, source = window["start"], window["end"], window["source"]
        raw = cache.setdefault(source["path"], (ROOT / source["path"]).read_bytes())
        body = raw[source["offset"]:][:end - start]
        require(digest(body) == source["body_sha256"] == row["body_sha256"], "Archived compiler body changed")
        target, linked, left, placed = image.body(start, end), bytearray(body), [], []
        for field, (value, rule) in zip(row["fields"], plan, strict=True):
            at, name = field["offset"], kind_of(field) + " " + rule
            require(body[at:at + 4] == bytes(4) and field["kind"] in (2, 4, 9, 22), "Unexpected relocation")
            entry = {"offset": at, "width": 4, "kind": field["kind"], "addend": field["addend"]}
            if field["kind"] == 22:  # R_X86_64_GOTTPOFF: kept masked with the relaxation the frozen window names
                value, rule = None, "thread-local"
                name = kind_of(field) + " " + rule
                entry["relaxation"] = relaxations(window)[at]
            if value is None:
                unplaced[name] += 1
                left.append(entry)
                continue
            want = struct.pack("<i", value - (start + at + 4))
            if want != target[at:at + 4]:
                rules[name]["refuted"] += 1
                refuted.append({"id": window["id"], "offset": at, "predicted": value, "rule": rule,
                                "name": field.get("code", kind_of(field))})
                left.append(entry)
                continue
            linked[at:at + 4] = want
            placed.append({"offset": at, "destination": value, "rule": rule})
            rules[name]["confirmed"] += 1
            require(struct.pack("<i", value + 8 - (start + at + 4)) != target[at:at + 4], "Shift control matched")
            shifted += 1
        fields = [{"offset": f["offset"], "width": 4, "kind": f["kind"], "addend": f["addend"],
                   **({"relaxation": relaxations(window)[f["offset"]]} if f["kind"] == 22 else {})}
                  for f in row["fields"]]
        old, new = compare(body, target, fields), compare(bytes(linked), target, left)
        require(old["relocation_qualified"] and new["relocation_qualified"], "Non-relocation bytes differ")
        records.append({"id": window["id"], "start": start, "end": end, "source_offset": len(output),
                        "unlinked_sha256": digest(body), "source_body_sha256": digest(bytes(linked)),
                        "raw_equal": new["raw_equal"], "raw_equal_bytes": [old["raw_equal_bytes"], new["raw_equal_bytes"]],
                        "placed": placed, "relocations": left})
        before, after = before + old["raw_equal_bytes"], after + new["raw_equal_bytes"]
        output += linked
    document = {"schema_version": 1, "work_item": HERE.name,
                "target": {"path": BASE.WITNESS.TARGET, "sha256": BASE.WITNESS.SHA},
                "summary": {"windows": len(records), "bytes": len(output), "raw_equal_bytes": [before, after],
                            "raw_equal_windows": sum(r["raw_equal"] for r in records),
                            "rules": {k: dict(sorted(v.items())) for k, v in sorted(rules.items())},
                            "not_predicted": dict(sorted(unplaced.items())),
                            "jump_table_anchors": len(linker.anchors), "jump_table_order_inversions": linker.inversions,
                            "shift_controls": shifted},
                "refuted_predictions": refuted, "records": records}
    return document, bytes(output), windows


OWNER = ("component", "label")


def registered(base, record, index):
    path = f"{REL}/comparison.json"
    return {**{k: v for k, v in base.items() if k not in ("source", "evidence", "relocations", "boundary_basis")},
            "boundary_basis": base["boundary_basis"] + "; operands linked by content and outside callers",
            "source": {"path": f"{REL}/placed.bin", "encoding": "binary", "offset": record["source_offset"],
                       "length": record["end"] - record["start"], "body_sha256": record["source_body_sha256"]},
            "evidence": path,
            "relocations": {"path": path, "pointer": ["records", index, "relocations"]} if record["relocations"] else None,
            "prior_candidate": base}


def same_body(a, b):
    """Equal apart from owner and label, which other packets may change without touching the comparison."""
    return {k: v for k, v in a.items() if k not in OWNER} == {k: v for k, v in b.items() if k not in OWNER}


def update_registry(previous, records):
    """Point each frozen window at this packet. The live owner and label are kept."""
    index = ROOT / "research/byte-windows.json"
    frozen = {w["id"]: (w, i) for i, w in enumerate(previous)}
    done, skipped = set(), []
    for path in (index, *(ROOT / s for s in json.loads(index.read_text(encoding="utf-8")).get("shards", ()))):
        document, changed = json.loads(path.read_text(encoding="utf-8")), path == index
        for at, live in enumerate(document["windows"]):
            if live["id"] not in frozen:
                continue
            base, i = frozen[live["id"]]
            mine = live["evidence"] == f"{REL}/comparison.json"
            if mine or same_body(live, base):
                owner = {k: live[k] for k in OWNER if k in live}
                new = registered({**base, **owner}, records[i], i)
                if mine:
                    new["prior_candidate"] = {**live["prior_candidate"], **owner}
                document["windows"][at], changed = new, changed or new != live
                done.add(live["id"])
            else:
                skipped.append(live["id"])
        if path == index:
            for name in ("comparison.json", "placed.bin"):
                document["evidence_sha256"][f"{REL}/{name}"] = digest((ROOT / REL / name).read_bytes())
        if changed:
            path.write_text(json.dumps(document, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    return sorted(done), skipped


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write comparison.json and placed.bin")
    parser.add_argument("--register", action="store_true", help="point the registry at this packet")
    args = parser.parse_args()
    document, output, previous = build()
    text = json.dumps(document, separators=(",", ":")) + "\n"
    if args.write:
        (HERE / "comparison.json").write_text(text, encoding="utf-8")
        (HERE / "placed.bin").write_bytes(output)
    require((HERE / "placed.bin").read_bytes() == output, "placed.bin differs from the replay")
    require((HERE / "comparison.json").read_text(encoding="utf-8") == text, "comparison.json differs from the replay")
    if args.register:
        done, skipped = update_registry(previous, document["records"])
        print("linked", len(done), "left alone because another packet changed them:", skipped)
    print(json.dumps(document["summary"], indent=1))


if __name__ == "__main__":
    main()
