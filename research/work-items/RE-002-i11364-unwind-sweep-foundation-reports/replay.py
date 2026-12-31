"""RE-002 #11364. Bind the actual compiler frames to complete #115 Foundation report bodies."""
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_registry as ledger

uc = ledger.uc
INVENTORY = HERE.parent / "RE-001-node115-foundation-binary-inventory/inventory.tsv"


def require(test, message):
    if not test:
        raise ValueError(message)


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def plan():
    with INVENTORY.open() as stream:
        owned = {int(r["start"], 16): int(r["bytes"]) for r in csv.DictReader(stream, delimiter="\t")
                 if r["decision"] == "foundation"}
    with (HERE / "plan.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    targets = {int(r["start"], 16): r for r in rows}
    require(len(targets) == len(rows) == 40 and sorted(targets) == list(targets), "target order")
    require(all(owned.get(a) == int(r["bytes"]) for a, r in targets.items()), "inventory scope")
    return targets


def reference(image, a, row):
    """Recover the earlier unplaced body and check every displacement against the linked instruction."""
    folder = HERE.parent / row["evidence"]
    doc = json.loads((folder / row["metadata"]).read_bytes())
    item = doc[row["collection"]][int(row["index"])]
    n = int(row["bytes"])
    require(number(item["start"]) == a and number(item["end"]) == a+n, "prior extent")
    require(image.frame(a)["range"] == n, "FDE range")
    if "compiled_source" in item:
        # The exact-copy packet has already placed nine of eleven fields.
        # Return to the full unplaced symbol and use the second copy's destinations.
        offset = item["source_offset"]
        partial = (folder / row["body"]).read_bytes()[offset:offset+n]
        require(digest(partial) == item["source_body_sha256"], "partial placement")
        original = item["compiled_source"]
        require(number(item["origin_start"]) == 0x2D4E080 and a == 0x4E3EAA0, "copy pairing")
        by_offset = {i: dst for i, _, _, dst in item["referents"]}
        require(len(by_offset) == len(item["relocations"]), "copy destinations")
        for r in item["relocations"]:
            r["destination"] = by_offset[r["offset"]]
        source = HERE.parents[2] / original["path"]
        offset = original["offset"]
        expected = original["body_sha256"]
    else:
        source = folder / row["body"]
        offset = number(item.get("source_offset", item.get("offset")))
        expected = item.get("source_body_sha256", item.get("body_sha256"))
    raw = source.read_bytes()[offset:offset+n]
    require(len(raw) == n and digest(raw) == expected,
            "prior symbol bytes")
    target = image.body(a, n)
    require(digest(target) == item["target_body_sha256"], "linked bytes")
    placed = bytearray(raw)
    fields = []
    end = 0
    for r in sorted(item["relocations"], key=lambda r: r["offset"]):
        i, kind = r["offset"], r.get("kind", r.get("type"))
        require(kind in (2, 4, 9) and r.get("width", 4) == 4 and r["addend"] == -4, "field form")
        require(end <= i <= n - 4 and raw[i:i+4] == bytes(4), "field offset")
        end = i + 4
        dest = number(r.get("destination", r.get("dest")))
        placed[i:end] = (dest - (a + end)).to_bytes(4, "little", signed=True)
        fields.append([i, kind])
    require(placed == target, "placement mismatch")
    return digest(raw), fields


def extract(image, targets, directory):
    by_build = defaultdict(lambda: defaultdict(list))
    for a, row in targets.items():
        by_build[row["build"]][int(row["bytes"])].append(a)
    found = {}
    for job, sizes in by_build.items():
        for path in sorted((directory / job).glob("hl.node.*.rcgu.o")):
            obj = uc.Object(path.read_bytes())
            for names, sec, pos, n in obj.functions():
                if n not in sizes:
                    continue
                body, mask = obj.body(sec, pos, n)
                for a in sizes[n]:
                    if not uc.same_code(body, mask, image.body(a, n)):
                        continue
                    rels = sorted([i-pos, k] for i, (k, _, add) in obj.relocations(sec).items()
                                  if pos <= i < pos+n and add == -4)
                    require(tuple((i, 4) for i, _ in rels) == mask, "object relocation coverage")
                    frame = obj.frame(sec, pos)
                    require(frame is not None, "missing compiler frame")
                    data = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in uc.FIELDS}
                    if data["types"] is not None:
                        data["types"] = list(data["types"])
                    record = dict(start=a, build=job, symbol=names[0], sha256=digest(body), fields=rels,
                                  frame=data, record=ledger.frame_digest(frame))
                    if a in found:
                        require(found[a]["record"] == record["record"], "ambiguous compiler frame")
                    found.setdefault(a, record)
    missing = set(targets) - set(found)
    require(not missing, f"missing symbols {sorted(map(hex, missing))}")
    return [found[a] for a in targets]


def decode(row):
    frame = dict(row["frame"])
    for k in ("cie", "cfa", "lsda"):
        if frame[k] is not None:
            frame[k] = bytes.fromhex(frame[k])
    if frame["types"] is not None:
        frame["types"] = tuple(frame["types"])
    return frame


def compare(image, targets, records):
    require([r["start"] for r in records] == list(targets), "missing or repeated record")
    lines = ["start\tpacket\tresult\trecord\tsymbol"]
    for r in records:
        a = r["start"]
        require(r["build"] == targets[a]["build"] and r["symbol"], "compiler variant")
        sha, fields = reference(image, a, targets[a])
        require((r["sha256"], r["fields"]) == (sha, fields), "compiler body or fields")
        frame = decode(r)
        require(ledger.frame_digest(frame) == r["record"], "compiler frame digest")
        delta = uc.differences(frame, image.frame(a))
        require(not delta, f"{a:#x} unequal frame {delta}")
        lines.append(f"{a:x}\t{r['build']}\tequal\t{r['record']}\t{r['symbol']}")
    return "\n".join(lines) + "\n"


def main():
    image, targets = uc.load_target(), plan()
    doc = json.loads((HERE / "objects.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "input hash")
    rows = doc["records"]
    if len(sys.argv) == 2:
        require(extract(image, targets, Path(sys.argv[1])) == rows, "fresh compiler export")
        print("Compiler records reproduced.", flush=True)
    text = compare(image, targets, rows)
    require(text == (HERE / "results.tsv").read_text(), "ledger mismatch")
    print("Linux x86-64 node #115", uc.SHA256, flush=True)
    print(len(rows), "exact frames across", sum(r["frame"]["range"] for r in rows), "code bytes", flush=True)
    print("Exception tables", sum(r["frame"]["lsda"] is not None for r in rows), flush=True)
    print("Relocations", sorted(Counter(k for r in rows for _, k in r["fields"]).items()), flush=True)
    print("Ledger SHA-256", digest(text.encode()), flush=True)


if __name__ == "__main__":
    main()
