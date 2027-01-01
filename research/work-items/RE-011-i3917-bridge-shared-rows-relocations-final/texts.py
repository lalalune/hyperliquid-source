#!/usr/bin/env python3
"""Does the text that an operand reaches in #115 occur in the Rust source that was compiled for the window?

Usage: texts.py [PACKET ...]   (packets with a previous.json; default: this one)

Two kinds of operands have a text of known length: a .rodata address followed by a constant length load, and a slice table in
.data.rel.ro. A text passes when each of its identifiers of three or more letters occurs as a word in the .rs files of the packets in the
row's prior_candidate chain, or of the crates and packets that these name by path. serde's camelCase and lower-case renames are allowed. That is a loose test: it finds
a type or field with another name, not a right name in the wrong place. Texts without such an identifier are not judged.
"""
import collections
import functools
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ITEMS / "RE-001-node115-relocation-engine"))
import engine  # noqa: E402

COMMON = {"struct", "with", "elements", "element", "tuple", "enum", "variant", "identifier", "field"}
LIBRARY = {"failed to fill whole buffer"}  # std::io::Read::read_exact


@functools.lru_cache(None)
def folders(name):
    todo, seen = [ITEMS / name], []
    while todo:
        d = todo.pop().resolve()
        if not d.is_dir() or not d.is_relative_to(ROOT) or any(d.is_relative_to(s) for s in seen):
            continue
        parts = d.relative_to(ROOT).parts
        packet = parts[:2] == ("research", "work-items") and len(parts) > 2
        if not (packet or parts[0] == "src" and len(parts) > 1) or "vendor" in parts:
            continue
        seen.append(d)
        for f in [*sorted(d.rglob("Cargo.toml")), *sorted(d.glob("*.py")), *sorted(d.glob("*.sh")), *sorted(d.glob("README.md"))]:
            if "vendor" in f.parts:
                continue
            text = f.read_text("utf-8", "replace")
            for m in re.findall(r'path = "([^"]+)"', text):
                to = f.parent / m
                todo.append(to if to.is_dir() else to.parent)
            if packet and len(parts) == 3 and len(seen) < 4:
                todo += [ITEMS / m for m in re.findall(r"RE-\d+-[\w-]+", text)]
            todo += [ROOT / "src" / m for m in re.findall(r"src/(node115[\w-]+|bridge|action[\w-]*|global-constants)", text)]
    return seen


@functools.lru_cache(None)
def words(name):
    found = set()
    for d in folders(name):
        for f in sorted(d.rglob("*.rs")):
            if "vendor" not in f.parts and f.stat().st_size < 5_000_000:
                found.update(re.findall(r"[A-Za-z_]\w*", f.read_text("utf-8", "replace")))
    camel = {re.sub(r"_(\w)", lambda m: m[1].upper(), w) for w in found}
    return found | camel | {w[:1].lower() + w[1:] for w in found} | {w.lower() for w in found}


def texts(image, start):
    code = image.read(start, image.starts[start])
    for off, (form, end, _) in sorted(engine.decode(code, start)[0].items()):
        if form != "rip":
            continue
        va = start + end + struct.unpack_from("<i", code, off)[0]
        if image.section(va) == ".rodata" and end + 5 <= len(code) and code[end] >> 3 == 0x17:
            size = struct.unpack_from("<I", code, end + 1)[0]
            raw = image.read(va, size) if 0 < size < 200 else b""
            if raw and all(32 <= c < 127 for c in raw):
                yield off, raw.decode()
        elif image.section(va) == ".data.rel.ro":
            for k in range(0, 512, 16):
                to = image.relative(va + k)
                size = struct.unpack("<Q", image.read(va + k + 8, 8))[0]
                if to is None or not 0 < size < 200 or image.section(to) != ".rodata":
                    break
                raw = image.read(to, size)
                if not all(32 <= c < 127 for c in raw) or raw.endswith(b".rs") or k and b" " in raw:
                    break  # another object starts here
                yield off, raw.decode()
                if b" " in raw:
                    break


def check(packet):
    image, files, count = engine.Image(), engine.Files(), collections.Counter()
    for row in json.loads((packet / "previous.json").read_text())["windows"]:
        names = {ref.split("/")[2] for old in files.chain(row) for ref in
                 (old["source"]["path"], old.get("evidence"), (old["relocations"] if isinstance(old.get("relocations"), dict) else {}).get("path"))
                 if isinstance(ref, str) and ref.startswith("research/work-items/")}
        known, found = set().union(*map(words, names)), collections.defaultdict(list)
        for off, text in texts(image, row["start"]):
            found[text].append(off)
        count["windows"] += 1
        count["windows with a text"] += bool(found)
        for text, at in found.items():
            need = set(re.findall(r"[A-Za-z_]\w{2,}", text)) - COMMON
            state = "library" if text in LIBRARY else "not judged" if not need else "in the source" if need <= known else "NOT IN THE SOURCE"
            count["texts: " + state] += 1
            if state.isupper():
                print("%#x+%s %r: %s" % (row["start"], ",+".join(map(str, at)), text, ", ".join(sorted(need - known))))
    print(packet.name, json.dumps(dict(sorted(count.items()))))


if __name__ == "__main__":
    for p in map(Path, sys.argv[1:] or [HERE]):
        check(p.resolve())
