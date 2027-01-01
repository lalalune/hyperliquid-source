#!/usr/bin/env python3
"""serde_json `serialize_field` windows of staking and vaults, compiled with the field names that #115 holds.

--write        keys.o.xz + windows.tsv + #115 -> placed.bin, comparison.json
--check        the same, compared with the stored files; then the corruption controls
--rows FILE    the replacement rows as JSON {shard: [row, ...]}, from the registry as it is now
"""
import collections
import hashlib
import json
import lzma
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ITEMS / "RE-001-node115-relocation-engine"), str(ITEMS / "RE-002-node115-data-objects")]
import engine as E  # noqa: E402
import objects  # noqa: E402

KEY, SIZE, FIELDS = 11, 55, [(11, 2), (21, 4), (46, 9)]     # the key; the call of serialize_entry; the slot of serde_json's error constructor


def sha(b): return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("repair: " + why)


def windows():
    """{start: (key, component, row id)}"""
    out = {}
    for line in (HERE / "windows.tsv").read_text().splitlines()[1:]:
        start, key, component, ident = line.split("\t")
        out[int(start, 16)] = key, component, ident
    return out


def functions():
    """{key: (symbol, code)}. The key is what the object's own relocation reaches, with the length that the code passes."""
    o, out = objects.Object("keys.o", lzma.decompress((HERE / "keys.o.xz").read_bytes())), {}
    for _, f in o.funcs:
        if "SerializeStruct$GT$15serialize_field" not in f[0] or f[5] != SIZE:
            continue
        code = o.body(f[3])[f[4]:f[4] + SIZE]
        rel = sorted((at - f[4], kind, sym, add) for at, kind, sym, add in o.rela(f[3]) if f[4] <= at < f[4] + SIZE)
        need([(r[0], r[1]) for r in rel] == FIELDS, f[0] + ": another form")
        size, s = struct.unpack_from("<I", code, KEY + 5)[0], o.syms[rel[0][2]]
        key = o.body(s[3])[s[4] + rel[0][3] + 4:][:size].decode()
        need(len(key) == size and (key not in out or out[key][1] == code), "two forms for " + key)
        out.setdefault(key, (f[0], code))
    return out


def rebuild(image, want, made):
    """(bodies with their operands placed, records): fails unless code, length and key all equal #115."""
    lo, size = image.named[".rodata"]["address"], image.named[".rodata"]["size"]
    rodata, placed, records = image.read(lo, size), bytearray(), []
    count = {k: rodata.count(k.encode()) for k in {w[0] for w in want.values()}}
    for start in sorted(want):
        key, component, ident = want[start]
        need(key in made, "no compiled function for " + key)
        symbol, code = made[key]
        need(image.starts.get(start) == SIZE, "%#x: not a function of %d bytes" % (start, SIZE))
        node, body, fields = image.read(start, SIZE), bytearray(code), []
        for at, kind in FIELDS:
            body[at:at + 4] = node[at:at + 4]
            to = start + at + 4 + struct.unpack_from("<i", node, at)[0]
            fields.append({"offset": at, "width": 4, "kind": kind, "addend": -4, "destination": to})
        need(bytes(body) == node, "%#x: code or length differs from #115" % start)
        need(image.read(fields[0]["destination"], len(key)) == key.encode(), "%#x: #115 holds another key" % start)
        records.append({"id": ident, "component": component, "start": start, "end": start + SIZE, "key": key, "copies_of_key_in_rodata": count[key], "symbol": symbol,
                        "source_offset": len(placed), "source_body_sha256": sha(bytes(body)), "compiled_body_sha256": sha(code), "placed": fields,
                        "relocations": [], "raw_equal": True})
        placed += body
    return bytes(placed), records


def write(check=False):
    image, want, made = E.Image(), windows(), functions()
    placed, records = rebuild(image, want, made)
    by = dict(sorted(collections.Counter(r["component"] for r in records).items()))
    doc = {"schema_version": 1, "target_sha256": E.SHA256, "object_sha256": sha(lzma.decompress((HERE / "keys.o.xz").read_bytes())), "windows": len(records), "by_component": by,
           "destinations": "read from #115: the key is compared as text, the call and the slot are filled and not shown to be right here", "records": records}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if not check:
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "comparison.json").write_text(text)
    need((HERE / "placed.bin").read_bytes() == placed and (HERE / "comparison.json").read_text() == text, "the stored files are stale")
    print("repair: %d windows compiled with their field name, all raw-equal: %s" % (len(records), json.dumps(by, sort_keys=True)))
    if check:
        controls(image, want, made)


def controls(image, want, made):
    """Every wrong input must be refused by rebuild()."""
    n = collections.Counter()

    def refused(name, w, m):
        try:
            rebuild(image, w, m)
        except (SystemExit, ValueError):
            n[name] += 1
            return
        need(False, "control accepted: " + name)

    for start, (key, *rest) in want.items():
        fake, (symbol, code) = "x" * len(key), made[key]
        refused("synthetic key of the right length", {start: (fake, *rest)}, {fake: (symbol, code)})
        for other in sorted(made):
            if other != key and len(other) == len(key):
                refused("another field name of the same length", {start: (other, *rest)}, made)
        for i in (0, KEY + 5, SIZE - 1):
            bad = bytearray(code)
            bad[i] ^= 1
            refused("a flipped byte outside the operands", {start: want[start]}, {key: (symbol, bytes(bad))})
        refused("a window moved by 16 bytes", {start + 16: want[start]}, made)
    print("controls refused: " + json.dumps(dict(sorted(n.items())), sort_keys=True))


def rows(path):
    doc = json.loads((HERE / "comparison.json").read_text())
    todo, out = {r["id"]: r for r in doc["records"]}, {}
    for shard in json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]:
        text = (ROOT / shard).read_text()
        if not any('"%s"' % k in text for k in todo):
            continue
        for w in json.loads(text)["windows"]:
            r = todo.get(w["id"])
            if r is None or w.get("target") != "node115":
                continue
            todo.pop(w["id"])
            need((w["start"], w["end"]) == (r["start"], r["end"]), w["id"] + ": another extent")
            if w["source"]["path"].startswith(REL + "/"):
                continue
            new = {k: v for k, v in w.items() if k not in E.STALE and k != "relocations"}
            new["prior_candidate"] = w
            new["source"] = {"path": REL + "/placed.bin", "encoding": "binary", "offset": r["source_offset"], "length": SIZE, "body_sha256": r["source_body_sha256"]}
            new["evidence"] = REL + "/comparison.json"
            new["boundary_basis"] = "Exact node #115 .text FDE; serde_json 1.0.154 rebuilt with the real field name, its operands placed as in #115"
            out.setdefault(shard, []).append(new)
    need(not todo, "not in the registry: " + ", ".join(todo))
    Path(path).write_text(json.dumps(out, sort_keys=True))
    print("rows: %d in %s" % (sum(map(len, out.values())), ", ".join("%s (%d)" % (k, len(v)) for k, v in sorted(out.items()))))


if __name__ == "__main__":
    mode = sys.argv[1:]
    if mode == ["--write"]: write()
    elif mode == ["--check"]: write(True)
    elif len(mode) == 2 and mode[0] == "--rows": rows(mode[1])
    else: raise SystemExit(__doc__)
