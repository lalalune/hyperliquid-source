#!/usr/bin/env python3
"""Bridge vote serializers of node #115 from published serde_json 1.0.152 and rmp-serde 1.3.0 without edits (static only; nothing is linked or run).

  rebuild.py --collect MODE=DIR...   read the objects of build.sh (DIR/*.o) into compiled.json and bodies.bin
  rebuild.py --compare MODE=DIR...   the same from another build, and compare with the two files
  rebuild.py --write | --check       fill the relocation fields, write or recompute records.json and placed.bin
  rebuild.py --self-test             corruption controls
  rebuild.py --apply                 point the registry rows at placed.bin (only inside work/four/land.sh)
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
sha = engine.sha
WIDTH = {2: 4, 4: 4, 9: 4}


class Objects:
    """The functions and constants of the objects of one build."""

    def __init__(self, folder):
        self.functions, self.data, self.places = {}, {}, {}
        for path in sorted(Path(folder).glob("*.o")):
            d = path.read_bytes()
            shoff, = struct.unpack_from("<Q", d, 40)
            size, count, names = struct.unpack_from("<HHH", d, 58)
            secs = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * size) for i in range(count)]
            text = lambda at: d[at:d.index(b"\0", at)].decode()
            label = [text(secs[names][4] + s[0]) for s in secs]
            table = next(s for s in secs if s[1] == 2)
            strings = secs[table[6]][4]
            syms = [struct.unpack_from("<IBBHQQ", d, p) for p in range(table[4], table[4] + table[5], 24)]
            syms = [(text(strings + s[0]), *s[1:]) for s in syms]
            rela = {}
            for s in secs:
                if s[1] == 4:
                    rela.setdefault(s[7], []).extend(struct.iter_unpack("<QQq", d[s[4]:s[4] + s[5]]))
            for name, info, _, sec, value, length in syms:
                if not sec or sec >= 0xff00 or not name or not length:
                    continue
                blob = d[secs[sec][4] + value:][:length] if secs[sec][1] != 8 else bytes(length)
                rows = [(o - value, i & 0xffffffff, i >> 32, a) for o, i, a in rela.get(sec, []) if value <= o < value + length]
                if info & 15 == 2:
                    fields = [[o, k, syms[s][0] or label[syms[s][3]], a] for o, k, s, a in sorted(rows)]
                    self.functions.setdefault(name, []).append((blob, fields))
                elif not rows:
                    self.data[name] = blob
                elif length == 24 and len(rows) == 1 and rows[0][1] == 1:  # a panic Location: path, length, line, column
                    to, plus = syms[rows[0][2]], rows[0][3]
                    size, line, column = struct.unpack("<QII", blob[8:])
                    path = d[secs[to[3]][4] + to[4] + plus:][:size]
                    self.places[name] = [path.decode(), line, column]


def compiled(mode, folder):
    """{address: function} of a build, with every function and constant that its operands name."""
    objects, out, used = Objects(folder), {}, {}
    for address, pattern in CASES[mode].items():
        size = engine_image().starts[int(address, 16)]
        found = {(b, json.dumps(f)): n for n, rows in objects.functions.items() if re.search(pattern, n) for b, f in rows if len(b) == size}
        code = engine_image().read(int(address, 16), size)
        fits = [(n, b, json.loads(f)) for (b, f), n in found.items() if not outside(b, json.loads(f), code)]
        assert len(fits) == 1, "%s %s: %d of %d functions of that name and length fit" % (mode, address, len(fits), len(found))
        name, body, fields = fits[0]
        out[address] = dict(name=name, body=body, fields=fields)
        for _, _, symbol, _ in fields:
            if len(objects.functions.get(symbol, [])) == 1:
                b, f = objects.functions[symbol][0]
                used[symbol] = dict(body=b, fields=[[o, k] for o, k, _, _ in f])
            elif symbol in objects.data:
                used[symbol] = dict(literal=objects.data[symbol].hex())
            elif symbol in objects.places:
                used[symbol] = dict(location=objects.places[symbol])
    return out, used


_image = []


def engine_image():
    if not _image:
        _image.append(engine.Image())
    return _image[0]


def outside(body, fields, target):
    """Offsets that differ outside the relocation fields."""
    hidden = {i for o, k, *_ in fields for i in range(o, o + (8 if k == 1 else 4))}
    if len(body) != len(target):
        return ["length %d against %d" % (len(body), len(target))]
    return [i for i in range(len(body)) if i not in hidden and body[i] != target[i]]


def gather(args):
    """The builds named in args; the recorded ones for the other modes."""
    index, blob = {}, b""
    given = dict(arg.split("=", 1) for arg in args)
    kept = load() if set(given) != set(CASES) else {}
    for mode in CASES:
        if mode in given:
            functions, used = compiled(mode, given[mode])
        else:
            functions, used = kept[mode]["functions"], kept[mode]["operands"]
        part = index[mode] = dict(functions={}, operands={})
        for key, table in (("functions", functions), ("operands", used)):
            for k, v in sorted(table.items()):
                body = v.pop("body", None)
                if body is not None:
                    v.update(offset=len(blob), size=len(body), sha256=sha(body))
                    blob += body
                part[key][k] = v
    return index, blob


def load():
    index, blob = json.loads((HERE / "compiled.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    for part in index.values():
        for v in [*part["functions"].values(), *part["operands"].values()]:
            if "size" in v:
                v["body"] = blob[v["offset"]:v["offset"] + v["size"]]
                assert sha(v["body"]) == v["sha256"], "bodies.bin changed"
    return index


def judge(image, field, use, dest, kind):
    """What besides the read address supports a destination."""
    symbol = field[2]
    if kind == 9:
        value = image.got.get(dest)
        assert value is not None, "no GOT slot at %#x" % dest
        if isinstance(value, str):
            return "import " + value[7:]
        dest = value
        if use is None:
            return "slot of %#x, name only" % dest
    if use is None:
        return "no compiled counterpart"
    if "literal" in use:
        want = bytes.fromhex(use["literal"])
        assert image.read(dest, len(want)) == want, "%s: other text at %#x" % (symbol, dest)
        return "text %r" % want.decode("latin-1")
    if "location" in use:
        path, line, column = use["location"]
        size, *at = struct.unpack("<QII", image.read(dest + 8, 16))
        text = image.read(image.relative(dest), size).decode()
        assert at == [line, column] and text.split("/")[-2:] == path.split("/")[-2:], "%s: other Location at %#x" % (symbol, dest)
        return "Location %s:%d:%d" % ("/".join(text.split("/")[-3:]), line, column)
    assert dest in image.starts, "%s: no function starts at %#x" % (symbol, dest)
    size = image.starts[dest]
    if size == len(use["body"]) and not outside(use["body"], use["fields"], image.read(dest, size)):
        return "body equal, %d bytes" % size
    return "body differs: compiled %d bytes, #115 %d" % (len(use["body"]), size)


def place(index, image, only=None):
    records, blob, whole = [], b"", {}
    for mode, part in index.items():
        for address, f in part["functions"].items():
            start = int(address, 16)
            if only and address != only:
                continue
            size, body = image.starts[start], bytearray(f["body"])
            target = image.read(start, size)
            bad = outside(f["body"], f["fields"], target)
            assert not bad, "%s differs outside its fields: %s" % (address, bad[:5])
            forms, rows, names = engine.decode(target, start)[0], [], {}
            for o, kind, symbol, addend in f["fields"]:
                assert WIDTH.get(kind) == 4 and bytes(body[o:o + 4]) == bytes(4), "%s+%d: relocation type %d" % (address, o, kind)
                form, end, _ = forms[o]
                assert form == ("branch" if kind == 4 else "rip"), "%s+%d is a %s operand" % (address, o, form)
                dest = start + end + struct.unpack_from("<i", target, o)[0]
                extra = addend + end - o  # position inside the named object
                assert names.setdefault((kind == 9, symbol, extra), dest) == dest, "%s: %s has two destinations" % (address, symbol)
                basis = judge(image, (o, kind, symbol, addend), part["operands"].get(symbol), dest - (0 if kind == 9 else extra), kind)
                struct.pack_into("<i", body, o, dest - start - end)
                rows.append([o, kind, symbol, addend, hex(dest), basis])
            assert len({v for v in names.values()}) == len(names), address + ": two names share a destination"
            assert bytes(body) == target
            records.append(dict(address=address, build=mode, name=f["name"], size=size, offset=len(blob), compiled_sha256=f["sha256"], placed_sha256=sha(body),
                                equal_before=sum(a == b for a, b in zip(f["body"], target)), outside_fields=size - 4 * len(rows), fields=rows))
            blob += body
            for (got, symbol, extra), dest in names.items():
                whole.setdefault((mode, symbol), set()).add(dest)
    return records, blob


def report(records):
    count = {}
    for r in records:
        for f in r["fields"]:
            key = re.sub(r"(text|import|slot|Location).*", r"\1", f[5]).split(",")[0].split(":")[0]
            count[key] = count.get(key, 0) + 1
        print("%s %d bytes, %s: %d of %d equal outside %d fields" % (r["address"], r["size"], r["build"], r["outside_fields"], r["outside_fields"], len(r["fields"])))
        for f in r["fields"]:
            if f[5].startswith("body differs"):
                print("   +%d %s %s" % (f[0], f[4], f[5]))
    print("%d functions, %d bytes, %d of them equal before the fields are filled; %d fields, all read from #115: %s" % (
        len(records), sum(r["size"] for r in records), sum(r["equal_before"] for r in records), sum(len(r["fields"]) for r in records), json.dumps(count, sort_keys=True)))


def self_test():
    image, index, refused = engine_image(), load(), dict(code=0, field=0, text=0, location=0, callee=0, swap=0)

    def fails(address):
        try:
            place(index, image, address)
        except (AssertionError, KeyError, ValueError):
            return True
        return False
    for part in index.values():
        for address, f in part["functions"].items():
            assert not fails(address)
            good, fields = f["body"], f["fields"]
            hidden = {i for o, *_ in fields for i in range(o, o + 4)}
            for i in range(0, len(good), max(1, len(good) // 25)):
                f["body"] = good[:i] + bytes([good[i] ^ 1]) + good[i + 1:]
                assert fails(address), (address, i)
                refused["field" if i in hidden else "code"] += 1
            f["body"] = good[:-1]
            assert fails(address)
            f["body"] = good
            f["fields"] = [[*fields[0][:2], fields[1][2], fields[1][3]], [*fields[1][:2], fields[0][2], fields[0][3]], *fields[2:]]
            if fields[0][2] != fields[1][2] and any(x[2] in (fields[0][2], fields[1][2]) for x in fields[2:]):
                assert fails(address), address + ": swapped names"
                refused["swap"] += 1
            f["fields"] = fields
            for symbol in {x[2] for x in fields}:
                use = part["operands"].get(symbol, {})
                if "literal" in use:
                    old, use["literal"] = use["literal"], "%02x" % (int(use["literal"][:2], 16) ^ 1) + use["literal"][2:]
                    assert fails(address), symbol
                    use["literal"] = old
                    refused["text"] += 1
                elif "location" in use:
                    use["location"][1] ^= 1
                    assert fails(address), symbol
                    use["location"][1] ^= 1
                    refused["location"] += 1
                elif use:
                    old = use["body"]
                    free = next(i for i in range(len(old)) if all(not o <= i < o + 4 for o, _ in use["fields"]))
                    dest = [x[5] for x in place(index, image, address)[0][0]["fields"] if x[2] == symbol][0]
                    if dest.startswith("body equal"):
                        use["body"] = old[:free] + bytes([old[free] ^ 1]) + old[free + 1:]
                        got = [x[5] for x in place(index, image, address)[0][0]["fields"] if x[2] == symbol][0]
                        assert got.startswith("body differs")
                        use["body"] = old
                        refused["callee"] += 1
    print("self-test: refused or noticed", json.dumps(refused))
    return refused


KIND = ("Rust 1.95.0 ThinLTO build of our harness with published serde_json 1.0.152 and rmp-serde 1.3.0, unedited, no added pass, "
        "%s; relocation fields read from #115")
WHERE = dict(votes="no added flag", vectors="one LLVM option -import-instr-evolution-factor=0.45")


def apply():
    rel = HERE.relative_to(ROOT).as_posix()
    assert rel == "research/work-items/" + HERE.name, "apply only from research/work-items"
    records = {int(r["address"], 16): r for r in json.loads((HERE / "records.json").read_text(encoding="utf-8"))["functions"]}
    top = json.loads((ROOT / engine.INDEX).read_text(encoding="utf-8"))
    docs, seen = {}, set()
    for path in sorted((HERE / "shards.txt").read_text(encoding="utf-8").split()):
        text = (ROOT / path).read_text(encoding="utf-8")
        doc = json.loads(text)
        for i, w in enumerate(doc["windows"]):
            r = records.get(w["start"])
            if r is None or w["target"] != "node115":
                continue
            seen.add(w["start"])
            assert w["end"] - w["start"] == r["size"] and w["target_body_sha256"] == r["placed_sha256"], r["address"]
            if w["source"]["path"].startswith(rel + "/"):
                continue
            new = {k: v for k, v in w.items() if k not in engine.STALE and k not in ("relocations", "prior_candidate")}
            new["source"] = dict(path=rel + "/placed.bin", encoding="binary", offset=r["offset"], length=r["size"], body_sha256=r["placed_sha256"])
            new.update(source_kind=KIND % WHERE[r["build"]], evidence=rel + "/records.json", prior_candidate=w)
            doc["windows"][i] = new
        docs[path] = doc, text
    assert seen == set(records), "rows not in their shards: %s" % [hex(x) for x in set(records) - seen]
    pins = top["evidence_sha256"]
    for name in ("placed.bin", "records.json"):
        pins[rel + "/" + name] = sha((HERE / name).read_bytes())
    docs[engine.INDEX] = top, (ROOT / engine.INDEX).read_text(encoding="utf-8")
    for path in sorted(docs, key=lambda p: p == engine.INDEX):
        doc, text = docs[path]
        assert path == engine.INDEX or path not in pins or pins[path] == sha(text.encode()), path + ": other bytes are pinned"
        lines = text.strip().split("\n")
        indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
        style = dict(indent=indent) if indent else dict(separators=(",", ":"))
        new = json.dumps(doc, ensure_ascii=text.isascii(), **style) + ("\n" if text.endswith("\n") else "")
        (ROOT / path).write_text(new, encoding="utf-8")
        if path in pins:
            pins[path] = sha(new.encode())
    print("registry: %d rows in %d files point at %s" % (len(seen), len(docs) - 1, rel))


def main(argv):
    if argv[:1] in (["--collect"], ["--compare"]):
        index, blob = gather(argv[1:])
        if argv[0] == "--compare":
            old = json.loads((HERE / "compiled.json").read_text(encoding="utf-8"))
            assert blob == (HERE / "bodies.bin").read_bytes() and json.loads(json.dumps(index)) == old, "the builds differ"
            print("compare: %d functions, %d bytes with operands, fields and names equal to the recorded build" % (sum(len(p["functions"]) for p in index.values()), len(blob)))
            return
        (HERE / "compiled.json").write_text(json.dumps(index, indent=1) + "\n", encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(blob)
        print("collect: %d functions" % sum(len(p["functions"]) for p in index.values()))
    elif argv in (["--write"], ["--check"]):
        records, blob = place(load(), engine_image())
        doc = dict(target_sha256=engine.SHA256, functions=records)
        if argv == ["--write"]:
            (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
            (HERE / "placed.bin").write_bytes(blob)
        assert json.loads((HERE / "records.json").read_text(encoding="utf-8")) == json.loads(json.dumps(doc)), "records.json differs"
        assert (HERE / "placed.bin").read_bytes() == blob, "placed.bin differs"
        report(records)
    elif argv == ["--self-test"]:
        self_test()
    elif argv == ["--apply"]:
        apply()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
