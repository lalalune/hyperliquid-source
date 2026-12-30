"""Compare compiled library functions with unregistered complete node #115 FDEs and check what they refer to.

census.py                            verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]     select from build.sh output; BUILD2 must reproduce BUILD
census.py --register                 put the records that nobody else registered into the shard
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require as _require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-i3923-foreach-joins-"
SHARD = ROOT / "research/byte-windows/abci-p02-foreach-joins.json"
UNITS = (2,)
MIN_LITERAL = 36
OWNERS = {"rayon": "1.10.0", "rayon_core": "1.12.1", "alloc": "rustc 1.95.0"}
SOURCE_KIND = "rustc 1.95.0 ThinLTO build (codegen-units 2) of vendored rayon over a packet stand-in slice for_each (one-word consumer)"
ABS64, PC32, PLT32, GOT, TPREL_GOT, TPREL = 1, 2, 4, (9, 41, 42), 22, 23
FILE = re.compile(rb"(?:z_vendor/|vendor/|/library/)([a-z_0-9-]+?)(?:-\d+\.\d+\.\d+[^/]*)?/(.*\.rs)$")


def require(condition, message):
    _require(bool(condition), message)


def digest(data):
    return sha256(data).hexdigest()


def generic(symbol):
    return re.sub(r"17h[0-9a-f]{16}E.*$", "", symbol)


def owner(symbol):
    """Crate whose source the function is. Glue and functions of the packet types earn nothing."""
    if "drop_in_place" in symbol or not symbol.startswith("_ZN"):
        return None
    head = symbol.split("$LT$", 1)[-1] if re.match(r"_ZN\d+_?\$LT\$", symbol) else symbol
    return next((n for n in OWNERS if symbol.startswith(f"_ZN{len(n)}{n}") or head.startswith(f"{n}..")), None)


def place(path, line, column):
    m = FILE.search(path)
    return [m[1].decode(), m[2].decode(), line, column] if m else None


class Image:
    """The capture: whole functions, relative relocations, imports and panic locations."""

    def __init__(self):
        self.data = data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(data) == NODE, "target digest")
        table = sections(data)
        self.parts = [s for s in table if s["address"] and s["type"] != 8]
        self.ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
        named = {s["name"]: s for s in table}
        raw = lambda n: data[named[n]["offset"]:named[n]["offset"] + named[n]["size"]]
        symbols, text = list(struct.iter_unpack("<IBBHQQ", raw(".dynsym"))), raw(".dynstr")
        self.pointers, self.imports = {}, {}
        for at, info, addend in struct.iter_unpack("<QQq", raw(".rela.dyn")):
            if info & 0xffffffff == 8:
                self.pointers[at] = addend
            elif info >> 32:
                name = symbols[info >> 32][0]
                self.imports[at] = text[name:text.index(b"\0", name)].decode()

    def at(self, address, size):
        for s in self.parts:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                start = s["offset"] + address - s["address"]
                return self.data[start:start + size]
        return b""

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def field(self, start, rel):
        """Address of the symbol that a four-byte PC-relative field refers to."""
        at = start + rel["offset"]
        return at + struct.unpack("<i", self.at(at, 4))[0] - rel["addend"]

    def location(self, address):
        """[crate, file, line, column] of a panic location."""
        raw = self.at(address, 24)
        if address not in self.pointers or len(raw) < 24:
            return None
        size, line, column = struct.unpack("<QII", raw[8:])
        return place(self.at(self.pointers[address], size), line, column) if size < 300 else None

    def callee(self, start, rel):
        """Function address or import name behind a call or a GOT load."""
        address = self.field(start, rel)
        if rel["kind"] in GOT:
            return self.pointers.get(address) or self.imports.get(address)
        return address


def read_object(path):
    """Functions of one ELF object with their relocations and what each one refers to."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: b"" if s["type"] == 8 else data[s["offset"]:s["offset"] + s["size"]]
    by_name = {s["name"]: s for s in table}
    if ".symtab" not in by_name:
        return [], {}
    text, symbols = part(by_name[".strtab"]), []
    for name, info, _, shndx, value, size in struct.iter_unpack("<IBBHQQ", part(by_name[".symtab"])):
        symbols.append((text[name:text.index(b"\0", name)].decode(), info & 15, shndx, value, size))
    relocations = {s["name"][5:]: sorted(struct.iter_unpack("<QQq", part(s))) for s in table if s["name"].startswith(".rela")}

    def referent(index, addend):
        name, kind, shndx, value, size = symbols[index]
        if not 0 < shndx < len(table) or kind == 2 or table[shndx]["name"].startswith(".text."):
            return ["symbol", name or table[shndx]["name"][6:]]
        section, start = table[shndx], value + addend + 4
        raw = part(section)
        end = value + size if size else len(raw)
        inner = [r for r in relocations.get(section["name"], []) if start <= r[0] < end]
        if not 0 <= start < end or len(raw) < end or re.search(r"\.cst\d+$", section["name"]):
            return ["data", None]
        if not inner:
            return ["bytes", raw[start:end].hex()]
        if all(i & 0xffffffff == PC32 for _, i, _ in inner) and len(inner) * 4 == end - start:
            return ["table", [a + symbols[i >> 32][3] - (at - start) for at, i, a in inner]]
        if end - start == 24 and [(r[0], r[1] & 0xffffffff) for r in inner] == [(start, ABS64)]:
            length, line, column = struct.unpack("<QII", raw[start + 8:end])
            _, _, where, base, _ = symbols[inner[0][1] >> 32]
            at = base + inner[0][2]
            found = place(part(table[where])[at:at + length], line, column)
            if found:
                return ["location", found]
        return ["data", None]

    functions, shared = [], {}
    for index, (name, kind, shndx, value, size) in enumerate(symbols):
        if kind == 1 and name and 0 < shndx < len(table):
            shared[name] = referent, index
        if kind != 2 or not name or not 0 < shndx < len(table):
            continue
        fields = []
        for at, info, addend in relocations.get(table[shndx]["name"], []):
            if value <= at < value + size:
                what = referent(info >> 32, addend)
                if what[0] == "table":
                    what = ["table", [entry - value for entry in what[1]]]
                rel = dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend)
                if rel["kind"] == TPREL_GOT:
                    rel["relaxation"] = "gottpoff-ie-le"
                fields.append((rel, what))
        functions.append((name, part(table[shndx])[value:value + size], fields))
    return functions, shared


def functions(build):
    """(symbol, units) -> body, fields for every function of all ThinLTO builds."""
    out = {}
    for units in UNITS:
        objects = sorted((Path(build) / f"u{units}/release/deps").glob("*.o"))
        require(objects, "missing build objects")
        loaded = [read_object(p) for p in objects if p.read_bytes()[:4] == b"\x7fELF"]
        shared = {n: v for _, s in loaded for n, v in s.items()}
        for found, _ in loaded:
            for name, body, fields in found:
                out[name, units] = body, [
                    (rel, shared[w[1]][0](shared[w[1]][1], rel["addend"]) if w[0] == "symbol" and w[1] in shared else w)
                    for rel, w in fields]
    return out


def allowed(body, rels):
    return (all(r["kind"] in (PC32, PLT32, TPREL_GOT, TPREL, *GOT) for r in rels)
            and len(body) - 4 * len(rels) >= MIN_LITERAL)


def agrees(image, start, rel, what):
    """True or False for a checked referent, None for one that is only recorded."""
    kind, value = what
    if rel["kind"] != PC32 or kind in ("symbol", "data"):
        return None
    address = image.field(start, rel) + rel["addend"] + 4
    if kind == "bytes":
        return image.at(address, len(value) // 2).hex() == value
    if kind == "table":
        return [address + e - start for e, in struct.iter_unpack("<i", image.at(address, 4 * len(value)))] == value
    return image.location(address) == value


def equal(image, start, body, rels):
    if image.ends.get(start) != start + len(body):
        return None
    try:
        result = compare(body, image.body(start), rels)
    except ValueError:  # the target has no such thread-local rewrite here
        return None
    return result if result["relocation_qualified"] else None


def select(build, registry):
    image, found = Image(), functions(build)
    taken = sorted((w["start"], w["end"]) for w in registry["windows"] if not w["id"].startswith(PREFIX))
    free = defaultdict(list)
    for a, b in image.ends.items():
        i = bisect_left(taken, (b,))
        if not i or taken[i - 1][1] <= a:
            free[b - a].append(a)

    @lru_cache(None)
    def same(key, address):
        body, fields = found[key]
        rels = [r for r, _ in fields]
        return allowed(body, rels) and equal(image, address, body, rels) is not None

    hits, stats = {}, Counter()
    for key in sorted(found):
        body, fields = found[key]
        rels = [r for r, _ in fields]
        if not allowed(body, rels):
            continue
        first = min((r["offset"] - 3 * (r["kind"] == TPREL_GOT) for r in rels), default=len(body))
        for a in free.get(len(body), ()):
            if image.at(a, first) != body[:first]:
                continue
            result = equal(image, a, body, rels)
            if result is None:
                continue
            if any(agrees(image, a, r, w) is False for r, w in fields):
                stats["another literal, table or location"] += 1
                continue
            if not owner(key[0]):
                stats["probe or glue symbol"] += 1
                continue
            calls = [(w[1], image.callee(a, r)) for r, w in fields if w[0] == "symbol" and r["kind"] in (PLT32, *GOT)]
            good = sum((n, key[1]) in found and isinstance(t, int) and same((n, key[1]), t) for n, t in calls)
            if a not in hits or good > hits[a][0]:
                hits[a] = good, key, result
    blob, offsets, records = bytearray(), {}, []
    for a, (good, key, result) in sorted(hits.items()):
        body, fields = found[key]
        offset = offsets.setdefault(body, len(blob))
        if offset == len(blob):
            blob += body
        records.append(dict(
            start=a, end=a + len(body), symbol=generic(key[0]), crate=owner(key[0]), codegen_units=key[1],
            source_offset=offset, source_body_sha256=digest(body), raw_equal_bytes=result["raw_equal_bytes"],
            callees_matching_this_build=good, relocations=[r for r, _ in fields],
            refers=[[w[0], generic(w[1])] if w[0] == "symbol" else w for _, w in fields]))
    doc = dict(target_sha256=NODE, bodies_sha256=digest(bytes(blob)), crates=OWNERS, excluded=dict(sorted(stats.items())),
               records=records)
    doc["totals"] = measure(image, doc, bytes(blob))
    return bytes(blob), doc


def named_callees(image, records):
    """Where each callee without type parameters leads. One name must mean one function."""
    out = defaultdict(set)
    for r in records:
        for rel, what in zip(r["relocations"], r["refers"]):
            if what[0] == "symbol" and rel["kind"] in (PLT32, *GOT) and not re.search(r"\$|helper|in_worker", what[1]):
                out[what[1]].add(image.callee(r["start"], rel))
    return out


def measure(image, doc, blob):
    """Recheck every record from the stored bodies and the capture."""
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    total, end = Counter(), 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end, "disjoint records")
        end = b
        body = blob[r["source_offset"]:r["source_offset"] + b - a]
        require(digest(body) == r["source_body_sha256"] and allowed(body, r["relocations"]), "source body")
        require(r["crate"] is not None and owner(r["symbol"]) == r["crate"], "dependency symbol")
        result = equal(image, a, body, r["relocations"])
        require(result and result["raw_equal_bytes"] == r["raw_equal_bytes"], f"comparison at {a:#x}")
        require(len(r["relocations"]) == len(r["refers"]), "referents")
        for rel, what in zip(r["relocations"], r["refers"]):
            checked = agrees(image, a, rel, what)
            require(checked is not False, f"{a:#x} refers to something else")
            total["checked_data_fields"] += bool(checked)
            total["locations"] += what[0] == "location"
            total["calls"] += what[0] == "symbol" and rel["kind"] in (PLT32, *GOT)
        total["callees_matching_this_build"] += r["callees_matching_this_build"]
        total["functions"] += 1
        total["bytes"] += b - a
        total["raw_equal_bytes"] += r["raw_equal_bytes"]
    total["shapes"] = len({r["source_body_sha256"] for r in doc["records"]})
    for name, targets in named_callees(image, doc["records"]).items():
        require(len(targets) == 1 and None not in targets, f"{name} leads to {targets}")
        total["named_callees"] += 1
    return dict(total)


def windows(doc, image):
    seen, rows = set(), []
    for i, r in enumerate(doc["records"]):
        again = r["source_body_sha256"] in seen
        seen.add(r["source_body_sha256"])
        rows.append(dict(
            id=f"{PREFIX}{r['start']:x}",
            label=f"{r['crate']} {OWNERS[r['crate']]} {r['symbol']} (type arguments are a layout-equivalent stand-in)",
            component="foundation", dependency="rust-alloc" if r["crate"] == "alloc" else "vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=digest(image.body(r["start"])),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind=SOURCE_KIND + (" (compiled body reused for another copy)" if again else ""),
            boundary_basis="Complete .eh_frame .text FDE and complete compiler function; literals, jump tables and panic locations agree",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]) if r["relocations"] else None))
    return rows


def register(doc, image):
    others = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                    if w["target"] == "node115" and not w["id"].startswith(PREFIX))
    rows = []
    for w in windows(doc, image):
        i = bisect_left(others, (w["end"],))
        if not i or others[i - 1][1] <= w["start"]:
            rows.append(w)
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(",", ":")) + "\n", encoding="utf-8")
    index, name = ROOT / "research/byte-windows.json", SHARD.relative_to(ROOT).as_posix()
    old = index.read_text(encoding="utf-8")
    top = json.loads(old)
    indent = len(old.split("\n")[1]) - len(old.split("\n")[1].lstrip()) if "\n" in old.rstrip() else None
    style = dict(indent=indent) if indent else dict(separators=(",", ":"))
    ascii_only = old.isascii()
    require(json.dumps(top, ensure_ascii=ascii_only, **style) + "\n" == old, "unknown index format")
    if name not in top["shards"]:
        top["shards"] = sorted(top["shards"] + [name])
    for file in ("bodies.bin", "census.json"):
        top["evidence_sha256"][f"{REL}/{file}"] = digest((HERE / file).read_bytes())
    index.write_text(json.dumps(top, ensure_ascii=ascii_only, **style) + "\n", encoding="utf-8")
    return rows


def main(argv):
    if argv[:1] == ["--write"]:
        registry = load_registry(ROOT)
        results = [select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds; excluded", doc["excluded"])
    doc, image = json.loads((HERE / "census.json").read_bytes()), Image()
    totals = measure(image, doc, (HERE / "bodies.bin").read_bytes())
    require(totals == doc["totals"], "totals")
    print("verified", json.dumps(totals))
    if argv == ["--register"]:
        rows = register(doc, image)
        print("registered", len(rows), "windows,", sum(w["end"] - w["start"] for w in rows), "bytes")


if __name__ == "__main__":
    main(sys.argv[1:])
