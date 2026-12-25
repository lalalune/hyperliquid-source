#!/usr/bin/env python3
"""The windows whose harness text only had the right length ("xxxxxxxxx", "opt_len_12_a"): rebuilt with the real text.

--write    expecting.o.xz + names.o.xz + texts.tsv + #115 -> placed.bin, comparison.json
--check    the same, compared with the stored files; then the corruption controls
--apply    point the registry rows at this packet (only inside work/four/land.sh, which holds the checkout lock)
"""
import collections
import hashlib
import json
import lzma
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lib  # noqa: E402
import engine as E  # noqa: E402
from lib import ROOT  # noqa: E402

NAME = "RE-001-node115-operand-content-audit"
REL = "research/work-items/" + NAME
INDEX = "research/byte-windows.json"
OBJECTS = "expecting.o.xz", "names.o.xz"      # built from expecting.rs and names/, see README
FILLED = "research/work-items/RE-004-i3913-fees-relocations-final/comparison.json"     # placed call fields of two of the windows before
WITNESS = "research/work-items/RE-007-alt-visitor-description-witness/comparison.json"


def sha(b): return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("repair: " + why)


def texts():
    """{window start: (text, component, id, size)}; the text is the one the row's label names."""
    out = {}
    for line in (HERE / "texts.tsv").read_text().splitlines()[1:]:
        start, size, text, component, ident = line.split("\t")
        out[int(start, 16)] = text, component, ident, int(size)
    return out


def functions():
    """{(text, size): (symbol, code, offset of the text field, other fields)}. The text is what the object's own relocation reaches."""
    out = {}
    for name in OBJECTS:
        o = lib.objects.Object(name, lzma.decompress((HERE / name).read_bytes()))
        c = lib.Compiled([o])
        for _, f in o.funcs:
            if name == "expecting.o.xz" and f[5] != 25 or "serialize_field" not in f[0] and "expecting_" not in f[0]:
                continue
            code = o.body(f[3])[f[4]:f[4] + f[5]]
            rel = [[at - f[4], k, add] for at, k, _, add in o.rela(f[3]) if f[4] <= at < f[4] + f[5]]
            data = [x for x in c.fields(o, f, {}) if x[1] == 2 and x[2][0] == "bytes"]
            if len(data) != 1:
                continue
            at, text = data[0][0], bytes.fromhex(data[0][2][1])
            need(struct.pack("<I", len(text)) in code, f[0] + ": the code does not pass the length of the text")
            need((text.decode(), f[5]) not in out, "two functions for " + text.decode())
            need(all(k in (2, 4) and add == -4 for _, k, add in rel), f[0] + ": unexpected relocations")
            out[text.decode(), f[5]] = f[0], code, at, [x for x in rel if x[0] != at]
    return out


def rebuild(image, want, made):
    """(bodies with the text operand placed, records): fails unless code, length and text all equal #115."""
    lo, size = image.named[".rodata"]["address"], image.named[".rodata"]["size"]
    rodata, where = image.read(lo, size), {}
    for t in {t for t, _ in made}:
        raw, hits = t.encode(), []
        at = rodata.find(raw)
        while at >= 0:
            hits.append(lo + at)
            at = rodata.find(raw, at + 1)
        where[t] = hits
    witness = {r["start"]: r["destination"] for r in json.loads((ROOT / WITNESS).read_text())["records"]}
    filled = {r["start"]: {f[0]: f[3] for f in r["fields"]} for r in json.loads((ROOT / FILLED).read_text())["records"] if r["start"] in want}
    placed, records = bytearray(), []
    for start in sorted(want):
        text, component, ident, size = want[start]
        need((text, size) in made, "no compiled function of %d bytes for %s" % (size, text))
        symbol, code, at, rest = made[text, size]
        node = image.read(start, size)
        holes = [(o, o + 4) for o in [at] + [x[0] for x in rest]]
        need(lib.mask(code, holes) == lib.mask(node, holes), hex(start) + ": code or length differs from #115")
        to = start + at + 4 + struct.unpack_from("<i", node, at)[0]
        need(to in where[text], "%#x: #115 holds another text at %#x" % (start, to))
        basis = "the only copy of the text in .rodata" if len(where[text]) == 1 else \
            "independent witness" if witness.get(start) == to else "read from #115, one of %d copies of the text" % len(where[text])
        fields, kept = {at: to}, []
        for o, k, a in list(rest):
            if o in filled.get(start, {}):
                fields[o] = filled[start][o]
                kept.append({"offset": o, "width": 4, "kind": k, "addend": a, "destination": fields[o], "basis": "as placed by " + FILLED.split("/")[2]})
        rest = [x for x in rest if x[0] not in fields]
        holes = [(at, at + 4)] + [(x[0], x[0] + 4) for x in rest]
        body = bytearray(code)
        for o, d in fields.items():
            struct.pack_into("<i", body, o, d - start - o - 4)
        body = lib.mask(bytes(body), holes[1:])
        need(body == lib.mask(node, holes[1:]), hex(start) + ": placed body differs")
        records.append({"id": ident, "component": component, "start": start, "end": start + size, "text": text, "symbol": symbol,
                        "source_offset": len(placed), "source_body_sha256": sha(body), "compiled_body_sha256": sha(code),
                        "placed": {"offset": at, "width": 4, "kind": 2, "addend": -4, "destination": to, "basis": basis}, "kept_calls": kept,
                        "relocations": [{"offset": o, "width": 4, "kind": k, "addend": a} for o, k, a in rest], "raw_equal": not rest})
        placed += body
    return bytes(placed), records


def document(records):
    return {"schema_version": 1, "target_sha256": E.SHA256, "objects": {n: sha(lzma.decompress((HERE / n).read_bytes())) for n in OBJECTS},
            "windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records), "raw_equal": sum(r["raw_equal"] for r in records),
            "by_component": dict(sorted(collections.Counter(r["component"] for r in records).items())),
            "by_basis": dict(sorted(collections.Counter(r["placed"]["basis"].split(",")[0] for r in records).items())), "records": records}


def files():
    index = json.loads((ROOT / INDEX).read_text())
    return [INDEX] + [s["path"] if isinstance(s, dict) else s for s in index["shards"]]


def result():
    return rebuild(E.Image(), texts(), functions())


def write(check=False):
    placed, records = result()
    text = json.dumps(document(records), indent=1) + "\n"
    if check:
        need((HERE / "placed.bin").read_bytes() == placed, "placed.bin is stale")
        need((HERE / "comparison.json").read_text() == text, "comparison.json is stale")
    else:
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "comparison.json").write_text(text)
    d = document(records)
    print("repair: %d windows, %d bytes, %d raw-equal; %s; %s" % (d["windows"], d["bytes"], d["raw_equal"], d["by_component"], d["by_basis"]))


def controls():
    """Every wrong input must be refused by rebuild()."""
    image, want, made = E.Image(), texts(), functions()
    n = collections.Counter()

    def refused(name, w, m):
        try:
            rebuild(image, w, m)
        except SystemExit:
            n[name] += 1
            return
        need(False, "control accepted: " + name)

    some = sorted(want)[::12] + [w for w in want if want[w][3] != 25]
    for start in some:
        t, comp, ident, size = want[start]
        fn = made[t, size]
        fake = "x" * len(t)
        refused("run of x of the right length", {start: (fake, comp, ident, size)}, {(fake, size): fn})
        for u, length in sorted(made):
            if length == size and u != t:
                same = len(u) == len(t)
                refused("another real text of the same length" if same else "a text of another length", {start: (u, comp, ident, size)}, {(u, size): made[u, size]})
                if same:
                    break
        for i in (0, len(fn[1]) - 1, fn[1].index(struct.pack("<I", len(t)))):
            code = bytearray(fn[1])
            code[i] ^= 1
            if i not in range(fn[2], fn[2] + 4) and not any(o <= i < o + 4 for o, _, _ in fn[3]):
                refused("a flipped byte outside the fields", {start: want[start]}, {(t, size): (fn[0], bytes(code)) + fn[2:]})
        refused("a window moved by 16 bytes", {start + 16: want[start]}, made)
    print("controls refused: " + json.dumps(dict(sorted(n.items()))))
    return n


def replacement(old, i, record):
    new = {k: v for k, v in old.items() if k not in E.STALE and k != "relocations"}
    new["prior_candidate"] = old
    new["source"] = {"path": REL + "/placed.bin", "encoding": "binary", "offset": record["source_offset"], "length": record["end"] - record["start"],
                     "body_sha256": record["source_body_sha256"]}
    new["evidence"] = REL + "/comparison.json"
    new["boundary_basis"] = "Exact node #115 .text FDE; rustc 1.95.0 rebuild with the real text, its operand placed at that text"
    if record["relocations"]:
        new["relocations"] = {"path": REL + "/comparison.json", "pointer": ["records", i, "relocations"]}
    return new


# Two older packets recompute from the registry and peel the later packets they know off a row. This one is a further layer on it.
SUCCESSORS = (
    ("research/work-items/RE-001-i3925-vaults-relocations",
     '    "research/work-items/RE-001-i3925-vaults-debug-literals/",\n)',
     '    "research/work-items/RE-001-i3925-vaults-debug-literals/",\n    "%s/",\n)' % REL),
    ("research/work-items/RE-001-i3917-bridge-relocations-raw-equal",
     "        # If already upgraded by us, use prior_candidate as base\n",
     "        # A later packet rebuilt the text of the placeholder harness and keeps the row it replaced\n"
     "        while w.get('evidence') == '%s/comparison.json':\n            w = w['prior_candidate']\n"
     "        # If already upgraded by us, use prior_candidate as base\n" % REL),
)


def successors():
    for packet, old, new in SUCCESSORS:
        script, manifest = ROOT / packet / "rebuild.py", ROOT / packet / "MANIFEST.sha256"
        text = script.read_text()
        if REL in text:
            continue
        before = sha(text.encode())
        need(text.count(old) == 1 and manifest.read_text().count(before) == 1, packet + ": rebuild.py or its manifest changed")
        text = text.replace(old, new)
        script.write_text(text)
        manifest.write_text(manifest.read_text().replace(before, sha(text.encode())))


def apply():
    need(HERE == (ROOT / REL).resolve(), "apply only from " + REL)
    records = {r["id"]: (i, r) for i, r in enumerate(json.loads((HERE / "comparison.json").read_text())["records"])}
    seen, docs = set(), {}
    for path in files():
        text = (ROOT / path).read_text()
        if path != INDEX and not any('"%s"' % k in text for k in records):
            continue
        doc = json.loads(text)
        for i, w in enumerate(doc.get("windows", [])):
            if w["id"] not in records or w.get("target") != "node115":
                continue
            at, r = records[w["id"]]
            need(w["id"] not in seen and (w["start"], w["end"]) == (r["start"], r["end"]), w["id"] + ": duplicate or another extent")
            seen.add(w["id"])
            if not w["source"]["path"].startswith(REL + "/"):
                doc["windows"][i] = replacement(w, at, r)
        docs[path] = doc, text
    need(seen == set(records), "%d windows are not in the registry" % len(set(records) - seen))
    pins = docs[INDEX][0]["evidence_sha256"]
    for name in ("placed.bin", "comparison.json"):
        pins[REL + "/" + name] = sha((HERE / name).read_bytes())
    for path in sorted(docs, key=lambda p: p == INDEX):
        doc, text = docs[path]
        need(path == INDEX or path not in pins or pins[path] == sha(text.encode()), path + ": the index pins other bytes")
        line = text.split("\n", 2)
        indent = len(line[1]) - len(line[1].lstrip()) if len(line) > 1 and line[1] else 0
        new = json.dumps(doc, ensure_ascii=text.isascii(), **(dict(indent=indent) if indent else dict(separators=(",", ":")))) + "\n" * text.endswith("\n")
        (ROOT / path).write_text(new)
        if path in pins:
            pins[path] = sha(new.encode())
    successors()
    print("registry: %d rows in %d files\n%s" % (len(seen), len(docs), "\n".join(sorted(docs))))


if __name__ == "__main__":
    mode = sys.argv[1:]
    if mode == ["--write"]: write()
    elif mode == ["--check"]: write(True); controls()
    elif mode == ["--apply"]: apply()
    else: raise SystemExit(__doc__)
