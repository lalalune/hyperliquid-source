#!/usr/bin/env python3
"""RE-002 #11389: revm-interpreter 41.0.0 opcode handlers of node 115, rebuilt with a lazy local context.

--generate DEPS [DEPS2]  compare harness builds with the handlers in the five #115 instruction tables,
                         require identical bodies from all builds, write bodies.bin, records.json and the shard
(no option)              recompute every result from bodies.bin and the target
--rebuild DEPS           also require every recorded body in a fresh build
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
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
PREFIX = "node115-revm-lazy-"
SHARD = "research/byte-windows/dep-revm-lazy-opcodes.json"
TABLES = (0x6441210, 0x6441F00, 0x6485EF8, 0x6486C60, 0x649EEA0)
# Handler names of revm-interpreter 41.0.0 (src/instructions.rs). The four CALL kinds share one generic.
HANDLER = {0x0A: "exp", 0x37: "calldatacopy", 0x39: "codecopy", 0x3E: "returndatacopy", 0x51: "mload",
           0x52: "mstore", 0x53: "mstore8", 0x5E: "mcopy", 0xF1: "call", 0xF2: "call", 0xF4: "call",
           0xFA: "call", 0xFD: "revert"}
WIDTH4 = (2, 4, 9, 41, 42)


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
        dyn, slots = self.sec[".rela.dyn"], {}
        for at in range(dyn["offset"], dyn["offset"] + dyn["size"], 24):
            where, info, addend = struct.unpack_from("<QQq", self.data, at)
            for base in TABLES:
                if info & 0xffffffff == 8 and base <= where < base + 2048 and (where - base) % 8 == 0:
                    slots.setdefault(addend, []).append((base, (where - base) // 8))
        self.slots = {a: sorted(s) for a, s in slots.items() if a in self.fdes}

    def read(self, start, end):
        s = self.sec[".text"]
        require(s["address"] <= start <= end <= s["address"] + s["size"], "outside .text: %x" % start)
        return self.data[s["offset"] + start - s["address"]:s["offset"] + end - s["address"]]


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
    symbols, owners = [], {}
    for i in range(sh[symtab][5] // 24):
        name, info, _, shndx, value, length = struct.unpack_from("<IBBHQQ", obj, sh[symtab][4] + 24 * i)
        if shndx == 0xffff:
            shndx, = struct.unpack_from("<I", obj, extended[4] + 4 * i)
        label = text(sh[symtab][6], name)
        if not label and 0 < shndx < count:
            label = re.sub(r"^\.text\.", "", text(names_at, sh[shndx][0]))
        symbols.append(label)
        if info & 15 == 2 and length and value == 0 and 0 < shndx < count and length == sh[shndx][5]:
            owners.setdefault(shndx, []).append(label)
    relocations = {}
    for s in sh:
        if s[1] == 4 and s[7] in owners:
            for at in range(s[4], s[4] + s[5], 24):
                offset, info, addend = struct.unpack_from("<QQq", obj, at)
                relocations.setdefault(s[7], []).append((offset, info & 0xffffffff, addend, symbols[info >> 32]))
    for i, labels in owners.items():
        yield sorted(labels)[0], obj[sh[i][4]:sh[i][4] + sh[i][5]], sorted(relocations.get(i, []))


def handler(symbol):
    """(module, name) of a revm_interpreter::instructions::<module>::<name> symbol, or None."""
    head = "_ZN16revm_interpreter12instructions"
    if not symbol.startswith(head):
        return None
    at, parts = len(head), []
    while at < len(symbol) and symbol[at].isdigit():
        n = re.match(r"\d+", symbol[at:])[0]
        at += len(n)
        parts.append(symbol[at:at + int(n)])
        at += int(n)
    return tuple(parts[:2]) if len(parts) >= 3 else None


def compiled(directory):
    rows = {}
    for path in sorted(Path(directory).glob("hl_node115_revm_w18_bin*.rcgu.o.rcgu.o")):
        for symbol, body, rel in functions(path.read_bytes()):
            symbol = re.sub(r"\.llvm\.\d+", "", symbol)
            if handler(symbol) and all(t in WIDTH4 for _, t, _, _ in rel):
                key = (body, tuple((o, t, a, re.sub(r"\.llvm\.\d+", "", s)) for o, t, a, s in rel))
                rows.setdefault(key, set()).add(symbol)
    require(rows, "no harness objects in " + str(directory))
    return rows


def plain(fields):
    return [dict(offset=o, width=4, type=t, addend=a, symbol=s) for o, t, a, s in fields]


def occupied():
    spans = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                   if w["target"] == "node115" and not w["id"].startswith(PREFIX))
    starts = [a for a, _ in spans]

    def check(a, b):
        i = bisect.bisect_right(starts, a)
        return bool(i and spans[i - 1][1] > a or i < len(spans) and spans[i][0] < b)
    return check


def generate(image, builds):
    found = [compiled(d) for d in builds]
    for other in found[1:]:
        require(set(other) == set(found[0]), "the builds emit different handler bodies")
    rows, taken = found[0], occupied()
    ordered = sorted(rows.items(), key=lambda kv: sorted(kv[1])[0])
    models, index, records, controls = [], {}, [], 0
    for start, slots in sorted(image.slots.items()):
        end = image.fdes[start]
        names = {HANDLER.get(op) for _, op in slots}
        if len(names) != 1 or None in names or taken(start, end):
            continue
        code, fits = image.read(start, end), []
        for (body, fields), symbols in ordered:
            symbol = sorted(symbols)[0]
            if len(body) != len(code) or handler(symbol)[1] not in names:
                continue
            if compare(body, code, plain(fields))["relocation_qualified"]:
                fits.append((body, fields, symbol))
            else:
                controls += 1
        if not fits:
            continue
        body, fields, symbol = fits[0]
        if (body, fields) not in index:
            index[body, fields] = len(models)
            models.append(dict(symbol=symbol, body=body, fields=fields))
        result = compare(body, code, plain(fields))
        records.append(dict(start=start, end=end, target_sha256=digest(code), model=index[body, fields],
                            handler="::".join(handler(symbol)), slots=[["%x" % b, op] for b, op in slots],
                            raw_equal=result["raw_equal_bytes"], relocations=plain(fields)))
    blob, out = bytearray(), []
    for m in models:
        out.append(dict(symbol=m["symbol"], offset=len(blob), length=len(m["body"]), body_sha256=digest(m["body"]),
                        relocations=plain(m["fields"])))
        blob += m["body"]
    for record in records:
        model = out[record["model"]]
        record.update(source_offset=model["offset"], source_body_sha256=model["body_sha256"])
    return bytes(blob), dict(target_sha256=SHA, tables=["%x" % t for t in TABLES], models=out, records=records,
                             rejected_same_length_bodies=controls)


def windows(doc):
    out = []
    for i, r in enumerate(doc["records"]):
        m = doc["models"][r["model"]]
        ops = ", ".join(sorted({"%#04x" % op for _, op in r["slots"]}))
        out.append(dict(id="%s%x" % (PREFIX, r["start"]),
                        label="revm-interpreter (41.0.0) instructions::%s, opcode %s" % (r["handler"], ops),
                        component="evm", dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
                        target_body_sha256=r["target_sha256"],
                        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=m["offset"], length=m["length"],
                                    body_sha256=m["body_sha256"]),
                        source_kind="published-crate rebuild",
                        boundary_basis="Complete .eh_frame .text FDE referenced by instruction-table slots of this opcode; "
                                       "rustc 1.95.0 ThinLTO build of unmodified revm 41.0.0 with a 24-byte lazy local context",
                        evidence=REL + "/records.json",
                        relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def check(image, blob, doc):
    require(doc["target_sha256"] == SHA, "records target")
    for m in doc["models"]:
        require(digest(blob[m["offset"]:m["offset"] + m["length"]]) == m["body_sha256"], "model digest")
    seen = set()
    for r in doc["records"]:
        m, at = doc["models"][r["model"]], "%x" % r["start"]
        body = blob[m["offset"]:m["offset"] + m["length"]]
        require(image.fdes.get(r["start"]) == r["end"] == r["start"] + len(body), "extent " + at)
        code = image.read(r["start"], r["end"])
        require(digest(code) == r["target_sha256"], "target bytes " + at)
        require(r.get("source_offset") == m["offset"] and r.get("source_body_sha256") == digest(body),
                "source binding " + at)
        require(r["relocations"] == m["relocations"], "relocations " + at)
        result = compare(body, code, r["relocations"])
        require(result["relocation_qualified"] and result["raw_equal_bytes"] == r["raw_equal"], "compare " + at)
        slots = image.slots.get(r["start"], [])
        require([["%x" % b, op] for b, op in slots] == r["slots"], "slots " + at)
        require({HANDLER[op] for _, op in slots} == {r["handler"].split("::")[1]}, "opcode " + at)
        require(r["handler"] == "::".join(handler(m["symbol"])), "symbol " + at)
        require(r["start"] not in seen, "duplicate " + at)
        seen.add(r["start"])
    return len(doc["records"]), sum(r["end"] - r["start"] for r in doc["records"]), sum(r["raw_equal"] for r in doc["records"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", nargs="+")
    ap.add_argument("--rebuild")
    a = ap.parse_args()
    image = Image()
    if a.generate:
        blob, doc = generate(image, a.generate)
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (ROOT / SHARD).write_text(json.dumps(windows(doc), indent=1) + "\n")
    blob, doc = (HERE / "bodies.bin").read_bytes(), json.loads((HERE / "records.json").read_text())
    require(json.loads((ROOT / SHARD).read_text()) == windows(doc), "shard differs from records")
    n, size, raw = check(image, blob, doc)
    if a.rebuild:
        rows = compiled(a.rebuild)
        for m in doc["models"]:
            body = blob[m["offset"]:m["offset"] + m["length"]]
            fields = tuple((f["offset"], f["type"], f["addend"], f["symbol"]) for f in m["relocations"])
            require((body, fields) in rows, "fresh build lacks " + m["symbol"])
        print("fresh build contains all %d bodies" % len(doc["models"]))
    print("%d windows, %d bytes, %d raw-equal, %d compiled bodies, %d same-name same-length bodies of other contexts rejected"
          % (n, size, raw, len(doc["models"]), doc["rejected_same_length_bodies"]))


if __name__ == "__main__":
    main()
