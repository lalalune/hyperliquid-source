#!/usr/bin/env python3
"""Bodies compiled for the types that #115 has at 23 fees windows whose stored body came from another type.

    census.py --objects DIR | --check | --apply

--objects reads the ELF objects that build.sh leaves in DIR and writes bodies.bin and records.json. --check needs no
objects: it compares every stored body and every compiled constant with #115 and runs the corruption controls. --apply
points the registry rows at this packet and is run by the landing script. The target is read as data and never run.
"""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path[:0] = [str(ROOT / "research/work-items/RE-001-node115-relocation-engine"), str(ROOT / "tools")]
import engine  # noqa: E402

need, sha = engine.need, engine.sha
FUNCTION = "STT_FUNC"


class Object:
    """One relocatable ELF object: its functions and what their relocations reach."""

    def __init__(self, path):
        from elftools.elf.elffile import ELFFile
        self.elf = ELFFile(open(path, "rb"))
        self.symbols = list(self.elf.get_section_by_name(".symtab").iter_symbols())
        self.data, self.rela = {}, {}
        for i, s in enumerate(self.elf.iter_sections()):
            if s.name.startswith(".rela"):
                self.rela[s["sh_info"]] = sorted(((r["r_offset"], r["r_info_type"], r["r_addend"], self.symbols[r["r_info_sym"]])
                                                  for r in s.iter_relocations()), key=lambda r: r[0])

    def section(self, i):
        if i not in self.data:
            self.data[i] = self.elf.get_section(i).data()
        return self.data[i]

    def functions(self):
        for y in self.symbols:
            if y["st_info"]["type"] == FUNCTION and y["st_size"] and isinstance(y["st_shndx"], int):
                yield y

    def named(self, index, at):
        """The function that covers a place in a text section."""
        for y in self.functions():
            if y["st_shndx"] == index and y["st_value"] <= at < y["st_value"] + y["st_size"]:
                return y.name, at - y["st_value"]
        return None

    def text_at(self, index, at):
        """The words of a pointer table, else the bytes, that a section holds from `at` to its end."""
        data, rows = self.section(index), [r for r in self.rela.get(index, []) if r[0] >= at]
        if not rows:
            header = self.elf.get_section(index)
            merged = header["sh_entsize"] if header["sh_flags"] & 0x10 and not header["sh_flags"] & 0x20 else 0  # .rodata.cst8, .rodata.cst16
            return {"data_hex": data[at:at + merged if merged else None].hex()}
        words, row = [], {r[0]: r for r in rows}
        if any(r[1] == 2 for r in rows):  # a jump table
            return {}
        for i in range(at, len(data) - 7, 8):
            value = struct.unpack_from("<Q", data, i)[0]
            if i not in row:
                words.append({"value": value})
                continue
            _, _, addend, symbol = row[i]
            if not isinstance(symbol["st_shndx"], int) or symbol["st_info"]["type"] == FUNCTION or \
                    self.elf.get_section(symbol["st_shndx"]).name.startswith(".text"):
                words.append({"role": symbol.name or "function"})
                continue
            to, size = symbol["st_value"] + addend, struct.unpack_from("<Q", data, i + 8)[0]
            words.append({"bytes": self.section(symbol["st_shndx"])[to:to + size].hex()})
        if len(words) == 3 and "bytes" in words[0] and bytes.fromhex(words[0]["bytes"]).endswith(b".rs"):  # a panic Location
            path = bytes.fromhex(words[0]["bytes"]).decode()
            return {"location": [path[path.rindex("/src/"):], words[2]["value"] & 0xffffffff, words[2]["value"] >> 32]}
        return {"words": words}

    def fields(self, y):
        """One row per relocation of a function, with the compiled name or constant that it reaches."""
        out, start = [], y["st_value"]
        for at, kind, addend, symbol in self.rela.get(y["st_shndx"], []):
            if not start <= at < start + y["st_size"]:
                continue
            x = {"offset": at - start, "width": 4, "kind": kind, "addend": -4}
            index = symbol["st_shndx"]
            if not isinstance(index, int):
                x["symbol"] = symbol.name
            elif symbol["st_info"]["type"] == FUNCTION:
                x["symbol"] = symbol.name
            elif self.elf.get_section(index).name.startswith(".text"):
                name, inside = self.named(index, symbol["st_value"] + addend + 4)
                need(inside == 0, "a call into the middle of " + name)
                x["symbol"] = name
            else:
                x.update(self.text_at(index, symbol["st_value"] + addend + 4))
            out.append(x)
        return out


def collect(folder):
    """Write bodies.bin and records.json from the objects."""
    image, plan = engine.Image(), json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    blob, records = bytearray(), []
    wanted = {}
    for row in plan["windows"]:
        for start in row["starts"]:
            wanted.setdefault((row["object"], row["symbol"]), []).append((int(start, 16), row))
    found = {}
    for (group, part), rows in wanted.items():
        size = {rows[0][1]["bytes"]}
        for path in sorted((folder / group).glob("*.o")) if (folder / group).is_dir() else [folder / (group + ".o")]:
            obj = Object(path)
            for y in obj.functions():
                if part in y.name and y["st_size"] in size:
                    body, fields = obj.section(y["st_shndx"])[y["st_value"]:y["st_value"] + y["st_size"]], obj.fields(y)
                    for start, row in rows:
                        if (start not in found and engine.byte_progress.compare(body, image.read(start, len(body)), fields)["relocation_qualified"]
                                and contents(image, start, fields)[1] == 0):
                            found[start] = y.name, path.name, body, fields, row
    missing = [hex(s) for rows in wanted.values() for s, _ in rows if s not in found]
    need(not missing, "no compiled body for " + ", ".join(missing))
    kept = {}
    for start, (name, path, body, fields, row) in sorted(found.items()):
        if body not in kept:
            kept[body] = len(blob)
            blob += body
        records.append({"start": start, "end": start + len(body), "type": row["type"], "symbol": name, "object": path, "build": row["object"],
                        "source_offset": kept[body], "source_body_sha256": sha(body), "relocations": fields})
    (HERE / "bodies.bin").write_bytes(blob)
    lines = ",\n".join(json.dumps(r, ensure_ascii=False) for r in records)
    (HERE / "records.json").write_text('{"target_sha256": "%s", "records": [\n%s\n]}\n' % (engine.SHA256, lines), encoding="utf-8")


def contents(image, start, fields):
    """(compiled constants that #115 has at the field's destination, those that it does not have, those without a check)."""
    same, other, open_ = 0, 0, 0
    for x in fields:
        if "symbol" in x:
            continue
        at = start + x["offset"]
        state = engine.constant_at(image, at + 4 + struct.unpack("<i", image.read(at, 4))[0], x)
        same, other, open_ = same + (state in ("constant", "constant of another release")), other + (state is False), open_ + (state is None)
    return same, other, open_


def check():
    image, doc, blob = engine.Image(), json.loads((HERE / "records.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    need(doc["target_sha256"] == engine.SHA256, "another target")
    total, flips, wrong = [0, 0, 0], 0, 0
    for r in doc["records"]:
        size = r["end"] - r["start"]
        body, target = blob[r["source_offset"]:r["source_offset"] + size], image.read(r["start"], size)
        need(sha(body) == r["source_body_sha256"], hex(r["start"]) + ": another stored body")
        result = engine.byte_progress.compare(body, target, r["relocations"])
        need(result["relocation_qualified"], hex(r["start"]) + ": differs outside the relocation fields")
        same, other, open_ = contents(image, r["start"], r["relocations"])
        need(other == 0, hex(r["start"]) + ": #115 has another constant")
        total = [a + b for a, b in zip(total, (same, other, open_))]
        masked = {x["offset"] + i for x in r["relocations"] for i in range(4)}
        for i in set(range(size)) - masked:
            bad = bytearray(body)
            bad[i] ^= 1
            need(not engine.byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], "a changed code byte passes")
            flips += 1
        for x in r["relocations"]:
            if x.get("data_hex"):
                bad = {**x, "data_hex": "%02x" % (int(x["data_hex"][:2], 16) ^ 1) + x["data_hex"][2:]}
                need(contents(image, r["start"], [bad])[1] == 1, "a changed constant passes")
                wrong += 1
    print("%d windows equal #115 outside %d relocation fields; %d compiled constants are what #115 has there, %d have no check" % (
        len(doc["records"]), sum(len(r["relocations"]) for r in doc["records"]), total[0], total[2]))
    print("controls: %d changed code bytes refused, %d changed constants refused" % (flips, wrong))


def replaced(w, records, rel):
    """The registry row of a window with the body of this packet; the row on main stays as prior_candidate."""
    n, r = records[w["start"]]
    need(w["end"] == r["end"], "another extent")
    new = {k: v for k, v in w.items() if k not in engine.STALE}
    new.update(prior_candidate=w, label="%s (%#x)" % (r["type"], r["start"]), evidence=rel + "/records.json",
               source_kind="rustc 1.95.0 harness with the type or field names of #115",
               source={"path": rel + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"],
                       "body_sha256": r["source_body_sha256"]},
               relocations={"path": rel + "/records.json", "pointer": ["records", n, "relocations"]})
    return new


def own_records():
    return {r["start"]: (i, r) for i, r in enumerate(json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"])}


def apply():
    """Point the registry rows at these bodies."""
    rel = "research/work-items/" + HERE.name
    need(HERE == (ROOT / rel).resolve(), "apply only from " + rel)
    records = own_records()
    index = json.loads((ROOT / engine.INDEX).read_text(encoding="utf-8"))
    pins, seen, files = index["evidence_sha256"], set(), []
    for path in index["shards"]:
        text = (ROOT / path).read_text(encoding="utf-8")
        doc, touched = json.loads(text), False
        for i, w in enumerate(doc.get("windows", [])):
            if w["target"] != "node115" or w["start"] not in records:
                continue
            seen.add(w["start"])
            if w["source"]["path"].startswith(rel + "/"):
                continue
            doc["windows"][i], touched = replaced(w, records, rel), True
        if touched:
            lines = text.strip().split("\n")
            indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
            new = json.dumps(doc, ensure_ascii=text.isascii(), **(dict(indent=indent) if indent else dict(separators=(",", ":")))) + "\n" * text.endswith("\n")
            need(path not in pins or pins[path] == sha(text.encode()), path + ": the index pins other bytes")
            (ROOT / path).write_text(new, encoding="utf-8")
            if path in pins:
                pins[path] = sha(new.encode())
            files.append(path)
    need(seen == set(records), "windows not registered: %s" % [hex(s) for s in set(records) - seen])
    for name in ("bodies.bin", "records.json"):
        pins[rel + "/" + name] = sha((HERE / name).read_bytes())
    text = (ROOT / engine.INDEX).read_text(encoding="utf-8")
    lines = text.strip().split("\n")
    indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
    (ROOT / engine.INDEX).write_text(json.dumps(index, ensure_ascii=text.isascii(), **(dict(indent=indent) if indent else dict(separators=(",", ":")))) + "\n" * text.endswith("\n"), encoding="utf-8")
    print("registry: %d rows in %d files" % (len(seen), len(files)))
    print("\n".join(files))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--objects"]:
        collect(Path(sys.argv[2]))
    elif sys.argv[1:] == ["--check"]:
        check()
    elif sys.argv[1:] == ["--apply"]:
        apply()
    else:
        sys.exit(__doc__)
