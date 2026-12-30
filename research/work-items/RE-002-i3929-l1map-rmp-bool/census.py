"""RE-002 #3929: match rmp-serde sequence writer of node 115 over L1Map pairs with bool values.

--generate DEPS [DEPS2]  compare the compiled objects with every open #115 FDE and write the packet
(no option)              recompute all results from bodies.bin and the target
--rebuild DEPS           also require that the bodies occur in a fresh build
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = "node115-l1bool-"
SHARD = "research/byte-windows/dep-rmp-l1map-bool.json"
CRATES = {"rmp_serde": ("rmp-serde", "1.3.0"), "serde_core": ("serde_core", "1.0.229"), "rmp": ("rmp", "0.8.14")}
MIN_FIXED = 48
WIDTH4 = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}


def require(ok, text):
    if not ok:
        raise SystemExit("FAIL: " + text)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        require(digest(self.data) == SHA, "target digest")
        self.sec = {s["name"]: s for s in sections(self.data)}
        self.fdes = {f["start"]: f["end"] for f in fde_extents(self.data)[1] if f["section"] == ".text"}
        self.locations = self.read_locations()

    def read(self, start, end, name=".text"):
        s = self.sec[name]
        require(s["address"] <= start <= end <= s["address"] + s["size"], f"{start:x} outside {name}")
        return self.data[s["offset"] + start - s["address"]:s["offset"] + end - s["address"]]

    def read_locations(self):
        out, ro, rel, dyn = {}, self.sec[".rodata"], self.sec[".data.rel.ro"], self.sec[".rela.dyn"]
        for at in range(dyn["offset"], dyn["offset"] + dyn["size"], 24):
            where, info, ptr = struct.unpack_from("<QQq", self.data, at)
            if info & 0xffffffff != 8 or not rel["address"] <= where <= rel["address"] + rel["size"] - 24:
                continue
            if not ro["address"] <= ptr < ro["address"] + ro["size"]:
                continue
            size, line, column = struct.unpack_from("<QII", self.data, rel["offset"] + where - rel["address"] + 8)
            if 6 <= size <= 220 and 1 <= line <= 50000 and 1 <= column <= 500:
                text = self.read(ptr, ptr + size, ".rodata")
                if text.endswith(b".rs"):
                    out[where] = f"{text.decode()}:{line}:{column}"
        return out


def functions(obj):
    """Yield (symbol, body, relocations) for every function that has a section of its own."""
    e_shoff, = struct.unpack_from("<Q", obj, 40)
    size, count, names_at = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)]
    count = count or sh[0][5]
    names_at = sh[0][6] if names_at == 0xffff else names_at
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * size) for i in range(count)]

    def text(table, at):
        begin = sh[table][4] + at
        return obj[begin:obj.index(b"\0", begin)].decode()
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    extended = next((s for s in sh if s[1] == 18), None)
    symbols, owners = [], defaultdict(list)
    for i in range(sh[symtab][5] // 24):
        name, info, _, shndx, value, length = struct.unpack_from("<IBBHQQ", obj, sh[symtab][4] + 24 * i)
        if shndx == 0xffff:
            shndx, = struct.unpack_from("<I", obj, extended[4] + 4 * i)
        label = text(sh[symtab][6], name)
        if not label and 0 < shndx < count:
            label = re.sub(r"^\.text\.", "", text(names_at, sh[shndx][0]))
        symbols.append(label)
        if info & 15 == 2 and length and value == 0 and 0 < shndx < count and length == sh[shndx][5]:
            owners[shndx].append(label)
    relocations = defaultdict(list)
    for s in sh:
        if s[1] == 4 and s[7] in owners:
            for at in range(s[4], s[4] + s[5], 24):
                offset, info, addend = struct.unpack_from("<QQq", obj, at)
                relocations[s[7]].append((offset, info & 0xffffffff, addend, symbols[info >> 32]))
    for i, labels in owners.items():
        yield sorted(labels)[0], obj[sh[i][4]:sh[i][4] + sh[i][5]], sorted(relocations[i])


def crate_of(symbol):
    m = re.match(r"_ZN\d+_\$LT\$(?:\$RF\$mut\$u20\$)?(\w+?)\.\.", symbol) or re.match(r"_ZN\d+?(rmp_serde|serde_core|rmp)\d", symbol)
    return CRATES.get(m[1]) if m else None


def compiled(directory):
    rows = {}
    for path in sorted(Path(directory).glob("*.rcgu.o.rcgu.o")):
        family = re.search(r"l1seq_((?:ring|l1)_[a-z])", path.name)
        family = family[1] if family else "shared"
        for symbol, body, rel in functions(path.read_bytes()):
            if crate_of(symbol) and all(t in WIDTH4 for _, t, _, _ in rel) and len(body) - 4 * len(rel) >= MIN_FIXED:
                key = (body, tuple((o, t, a) for o, t, a, _ in rel))
                row = dict(family=family, symbol=re.sub(r"\.llvm\.\d+", "", symbol), body=body,
                           fields=[(o, t, a, re.sub(r"\.llvm\.\d+", "", s)) for o, t, a, s in rel])
                if key not in rows or (row["family"], row["symbol"]) < (rows[key]["family"], rows[key]["symbol"]):
                    rows[key] = row
    require(rows, "no harness objects")
    return [rows[k] for k in sorted(rows)]


def plain(fields):
    return [dict(offset=o, width=4, type=t, addend=a) for o, t, a, *_ in fields]


def occupied():
    spans = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                   if w["target"] == "node115" and not w["id"].startswith(PREFIX))
    starts = [a for a, _ in spans]

    def check(a, b):
        i = bisect.bisect_right(starts, a)
        return bool(i and spans[i-1][1] > a or i < len(spans) and spans[i][0] < b)
    return check


def operand(code, start, field):
    value, = struct.unpack_from("<i", code, field[0])
    return start + field[0] + value - field[2]


def replay(image, models, matches):
    """Predict each operand only from the operands of the other windows that name the same symbol."""
    seen = defaultdict(dict)
    codes = {}
    for start, index in matches:
        m = models[index]
        end = start + len(m["body"])
        require(image.fdes.get(start) == end, f"extent of {start:x}")
        code = codes[start] = image.read(start, end)
        require(compare(m["body"], code, plain(m["fields"]))["relocation_qualified"], f"code at {start:x}")
        for f in m["fields"]:
            seen[m["family"], WIDTH4[f[1]][:3], f[3]].setdefault(start, set()).add(operand(code, start, f))
    records, placed = [], bytearray()
    for start, index in matches:
        m, code = models[index], codes[start]
        body, left, counts, places = bytearray(m["body"]), [], Counter(), set()
        for f in m["fields"]:
            votes = set().union(*[v for s, v in seen[m["family"], WIDTH4[f[1]][:3], f[3]].items() if s != start])
            state = "unpredicted" if not votes else "ambiguous"
            if len(votes) == 1:
                struct.pack_into("<i", body, f[0], votes.pop() + f[2] - start - f[0])
                state = "equal"
                if bytes(body[f[0]:f[0]+4]) != code[f[0]:f[0]+4]:
                    body[f[0]:f[0]+4] = m["body"][f[0]:f[0]+4]
                    state = "wrong"
            if state != "equal":
                left.append(f)
            counts[state] += 1
            if f[1] == 2 and operand(code, start, f) in image.locations:
                places.add(image.locations[operand(code, start, f)])
        result = compare(bytes(body), code, plain(left))
        require(result["relocation_qualified"], f"placed code at {start:x}")
        records.append(dict(start=start, end=start+len(code), target_sha256=digest(code), model=index, source_offset=len(placed),
                            source_body_sha256=digest(bytes(body)), raw_equal=result["raw_equal_bytes"],
                            raw_equal_unplaced=compare(m["body"], code, plain(m["fields"]))["raw_equal_bytes"],
                            operands=dict(sorted(counts.items())), locations=sorted(places), relocations=plain(left)))
        placed += body
    return records, bytes(placed)


def label(m, r):
    name, version = crate_of(m["symbol"])
    parts = re.findall(r"(?<=\d)(collect_seq|serialize_[a-z_0-9]+?|serialize|end|[a-z_]+)(?=17h|$)", m["symbol"])
    return "{} ({}) {} ({:#x})".format(name, version, parts[-1] if parts else "function", r["start"])


def windows(models, records):
    return [dict(id="{}{:x}".format(PREFIX, r["start"]), label=label(models[r["model"]], r), component="foundation",
                 dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
                 target_body_sha256=r["target_sha256"],
                 source=dict(path=f"{REL}/placed.bin", encoding="binary", offset=r["source_offset"],
                             length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
                 source_kind="published-crate rebuild with operands predicted from the other windows",
                 boundary_basis="Complete .text FDE",
                 evidence=f"{REL}/records.json",
                 relocations=dict(path=f"{REL}/records.json", pointer=["records", i, "relocations"]))
            for i, r in enumerate(records)]


def load():
    doc = json.loads((HERE / "records.json").read_bytes())
    bodies, models = (HERE / "bodies.bin").read_bytes(), []
    require(digest(bodies) == doc["bodies_sha256"], "bodies.bin digest")
    for m in doc["models"]:
        models.append(dict(m, body=bodies[m["offset"]:m["offset"]+m["size"]], fields=[tuple(f) for f in m["fields"]]))
    return doc, models


def document(models, records, placed):
    out, bodies = [], bytearray()
    for m in models:
        out.append(dict(family=m["family"], symbol=m["symbol"], offset=len(bodies), size=len(m["body"]), fields=m["fields"]))
        bodies += m["body"]
    doc = dict(target_sha256=SHA, bodies_sha256=digest(bytes(bodies)), placed_sha256=digest(placed), models=out, records=records)
    return (json.dumps(doc, separators=(",", ":")) + "\n").encode(), bytes(bodies)


def generate(image, directory):
    rows, taken, by_size = compiled(directory), occupied(), defaultdict(list)
    for a, b in image.fdes.items():
        if not taken(a, b):
            by_size[b - a].append(a)
    found = {}
    for i, m in enumerate(rows):
        for a in by_size.get(len(m["body"]), ()):
            if compare(m["body"], image.read(a, a + len(m["body"])), plain(m["fields"]))["relocation_qualified"]:
                found.setdefault(a, []).append(i)
    weight = Counter(rows[i]["family"] for v in found.values() for i in v)
    chosen = {a: min(v, key=lambda i: (-weight[rows[i]["family"]], rows[i]["family"], rows[i]["symbol"])) for a, v in found.items()}
    used = sorted(set(chosen.values()))
    return [rows[i] for i in used], [(a, used.index(chosen[a])) for a in sorted(chosen)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generate", nargs="+", metavar="DEPS")
    parser.add_argument("--rebuild", metavar="DEPS")
    args = parser.parse_args()
    image = Image()
    if args.generate:
        models, matches = generate(image, args.generate[0])
        for other in args.generate[1:]:
            require(generate(image, other) == (models, matches), "two builds differ")
            print("second build gives the same models and matches")
        records, placed = replay(image, models, matches)
        text, bodies = document(models, records, placed)
        (HERE / "records.json").write_bytes(text)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "placed.bin").write_bytes(placed)
        shard = dict(schema_version=1, windows=windows(models, records))
        (ROOT / SHARD).write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    doc, models = load()
    records, placed = replay(image, models, [(r["start"], r["model"]) for r in doc["records"]])
    text, bodies = document(models, records, placed)
    require(text == (HERE / "records.json").read_bytes() and bodies == (HERE / "bodies.bin").read_bytes()
            and placed == (HERE / "placed.bin").read_bytes(), "packet drift")
    require(json.loads((ROOT / SHARD).read_bytes())["windows"] == windows(models, records), "registered windows")
    if args.rebuild:
        fresh = {(m["body"], tuple(m["fields"])) for m in compiled(args.rebuild)}
        require(all((m["body"], tuple(m["fields"])) in fresh for m in models), "rebuilt bodies")
        print("every body occurs in the fresh build")
    print(HERE.name, SHA)
    total = sum((Counter(r["operands"]) for r in records), Counter())
    print("functions", len(records), "bytes", sum(r["end"] - r["start"] for r in records), "distinct bodies", len(models))
    print("raw equal before placement", sum(r["raw_equal_unplaced"] for r in records), "after", sum(r["raw_equal"] for r in records))
    print("operands", dict(sorted(total.items())), "fully equal functions", sum(not r["relocations"] for r in records))
    print("locations", dict(sorted(Counter(p for r in records for p in r["locations"]).items())))
    groups = defaultdict(list)
    for r in records:
        m = models[r["model"]]
        groups[m["family"].split("_")[0], r["end"] - r["start"], label(m, r).split(" (0x")[0]].append(r)
    for k in sorted(groups):
        print(*k, len(groups[k]), " ".join("{:x}".format(r["start"]) for r in groups[k]))


if __name__ == "__main__":
    main()
