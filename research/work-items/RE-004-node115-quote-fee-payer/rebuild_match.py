"""Compare functions of a rebuilt Rust harness with complete node 115 FDEs. Static; runs no node code.

A packet passes a Spec. generate() builds the harness in an empty directory, finds for every claimed FDE the
compiled functions that are equal outside relocation fields, and picks one per FDE so that every function
symbol leads to a single node address. Constants that a relocation refers to are compared as well.
"""
import argparse
import copy
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KINDS = (2, 4, 9, 41, 42)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass
class Spec:
    packet: Path
    package: str
    targets: list  # (start, symbol regex)
    anchors: dict = field(default_factory=dict)  # symbol regex -> node address, or tuple of them
    toolchain: str = "+1.95.0"
    callers: dict = field(default_factory=dict)  # start -> exact list of direct call or jump sites
    unmatched: tuple = ()  # starts recorded as same-size candidates whose bytes differ outside relocations

    @property
    def build(self):
        return ["cargo", self.toolchain, "rustc", "-p", self.package, "--release", "--locked", "--", "-C", "save-temps"]


def plain(name):
    """Symbol name without section prefix, local suffix and hash."""
    return re.sub(r"17h[0-9a-f]{16}E.*$", "", re.sub(r"^[.]*(text|rodata)[.]+", "", name))


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        rows = struct.iter_unpack("<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]])
        self.pointers = {slot: addend for slot, kind, addend in rows if kind & 0xFFFFFFFF == 8}

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        at = row["offset"] + va - row["address"]
        return self.data[at:at + size]

    def calls_to(self, target):
        row = next(s for s in self.sections if s["name"] == ".text")
        base, code = row["address"], self.data[row["offset"]:row["offset"] + row["size"]]
        return sorted(base + m.start() for m in re.finditer(rb"[\xe8\xe9]", code) if m.start() + 5 <= len(code)
                      and base + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0] == target)


class Object:
    """Functions of one relocatable ELF file, with named relocations and the constants they refer to."""
    def __init__(self, raw):
        self.raw = raw
        shoff, = struct.unpack_from("<Q", raw, 40)
        count, shstr = struct.unpack_from("<HH", raw, 60)
        self.head = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]
        table = next((h for h in self.head if h[1] == 2), None)
        self.names, self.strings = self.head[shstr][4], self.head[table[6]][4] if table else 0
        self.symbols = [struct.unpack_from("<IBBHQQ", raw, at)
                        for at in range(table[4], table[4] + table[5], 24)] if table else []
        self.rela = {h[7]: h for h in self.head if h[1] == 4}

    def text(self, at):
        return self.raw[at:self.raw.index(b"\0", at)].decode()

    def name(self, i):
        sym = self.symbols[i]
        return self.text(self.strings + sym[0]) if sym[0] else self.text(self.names + self.head[sym[3]][0])

    def relocations(self, section, start, size):
        head = self.rela.get(section)
        rows = [struct.unpack_from("<QQq", self.raw, at)
                for at in range(head[4], head[4] + head[5], 24)] if head else []
        return sorted((o - start, info & 0xFFFFFFFF, info >> 32, a) for o, info, a in rows if start <= o < start + size)

    def constant(self, i, skip):
        """Bytes and pointers of a local constant from offset skip, or None for code and external symbols."""
        sym = self.symbols[i]
        if not 0 < sym[3] < len(self.head):
            return None
        head, secname = self.head[sym[3]], self.text(self.names + self.head[sym[3]][0])
        if head[2] & 4 or not secname.startswith((".rodata", ".data.rel.ro")):
            return None
        # A zero-size local in a mergeable constant section (.LCPI in .rodata.cst16) is one entry, not the section rest.
        whole = head[9] if head[2] & 0x10 and not head[2] & 0x20 and head[9] else head[5] - sym[4]
        start, size = sym[4] + skip, (sym[5] or whole) - skip
        if size <= 0 or head[1] == 8:
            return None
        pointers = []
        for offset, _, target, addend in self.relocations(sym[3], start, size):
            inner = self.constant(target, addend)
            pointers.append([offset, inner["bytes"] if inner else None])
        return {"bytes": self.raw[head[4] + start:head[4] + start + size].hex(), "pointers": pointers}

    def functions(self):
        for i, sym in enumerate(self.symbols):
            if sym[1] & 15 != 2 or not 0 < sym[3] < len(self.head) or not sym[5]:
                continue
            at = self.head[sym[3]][4] + sym[4]
            rows = self.relocations(sym[3], sym[4], sym[5])
            if any(kind not in KINDS for _, kind, _, _ in rows):
                continue
            yield self.name(i), self.raw[at:at + sym[5]], [
                {"offset": o, "kind": k, "addend": a, "width": 4, "symbol": self.name(s),
                 "constant": self.constant(s, a + 4) if k == 2 else None} for o, k, s, a in rows]


def constant_matches(node, constant, at):
    """Compare a constant. Panic locations keep line and column; their path length depends on the source root."""
    raw, pointers = bytes.fromhex(constant["bytes"]), constant["pointers"]
    if not pointers:
        return node.read(at, len(raw)) == raw
    if len(raw) == 24 and len(pointers) == 1 and pointers[0][0] == 0 and pointers[0][1]:
        path = bytes.fromhex(pointers[0][1])[:struct.unpack_from("<Q", raw, 8)[0]]
        size, = struct.unpack("<Q", node.read(at + 8, 8))
        other = node.read(node.pointers[at], size) if at in node.pointers and size < 300 else b""
        return node.read(at + 16, 8) == raw[16:] and path.split(b"/")[-2:] == other.split(b"/")[-2:]
    return False


def other_differences(code, target, relocations):
    """Offsets where the bodies differ outside the four-byte relocation fields."""
    masked = {r["offset"] + i for r in relocations for i in range(4)}
    return [i for i, (a, b) in enumerate(zip(code, target)) if a != b and i not in masked]


def destinations(node, start, target, relocations):
    return [start + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0] for r in relocations]


def bindings(node, start, name, relocations, anchors):
    """Symbol -> node address for one function at one FDE, or None when a constant or anchor disagrees."""
    out = {name: start}
    target = node.read(start, node.fdes[start] - start)
    for row, at in zip(relocations, destinations(node, start, target, relocations)):
        if row["constant"]:
            # Object.constant reads from symbol + addend + 4 (a reference into a string); compare the same bytes.
            if not constant_matches(node, row["constant"], at + row["addend"] + 4):
                return None
        elif out.setdefault(row["symbol"], at) != at:
            return None
    for pattern, at in anchors.items():
        allowed = (at,) if isinstance(at, int) else at
        if any(re.search(pattern, symbol) and value not in allowed for symbol, value in out.items()):
            return None
    return out


def merge(table, extra):
    """Join two symbol tables. Two symbols may share an address only when their paths are equal."""
    out = dict(table)
    for symbol, at in extra.items():
        if out.setdefault(symbol, at) != at:
            return None
    owner = {}
    for symbol, at in out.items():
        if owner.setdefault(at, plain(symbol)) != plain(symbol):
            return None
    return out


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    subprocess.run(spec.build, cwd=spec.packet / "harness", env=env, check=True)
    for path in sorted((target_dir / "release/deps").glob("*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            yield from Object(raw).functions()


def solve(spec, node, functions):
    options = []
    for start, pattern in spec.targets:
        size, rows, seen = node.fdes[start] - start, [], set()
        for name, code, relocations in functions:
            if len(code) != size or not re.search(pattern, name) or (name, code) in seen:
                continue
            seen.add((name, code))
            if start not in spec.unmatched and not compare(code, node.read(start, size), relocations)["relocation_qualified"]:
                continue
            table = bindings(node, start, name, relocations, spec.anchors)
            if table:
                rows.append((name, code, relocations, table))
        require(rows, "no rebuilt function fits %#x" % start)
        options.append((start, sorted(rows, key=lambda r: (r[0], r[1]))))
    found = []

    def walk(i, table, picks):
        if i == len(options):
            found.append(picks)
            return True
        for row in options[i][1]:
            joined = merge(table, row[3])
            if joined is not None and walk(i + 1, joined, picks + [(options[i][0], row)]):
                return True
        return False
    require(walk(0, {}, []), "no assignment gives every symbol one address")
    return found[0]


def sources(spec):
    root = spec.packet / "harness"
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(root.rglob("*"))
            if p.is_file() and (p.suffix in (".rs", ".toml") or p.name == "Cargo.lock")}


def generate(spec, node, target_dir):
    records, blob = [], b""
    for start, (name, code, relocations, _) in solve(spec, node, list(compile_functions(spec, target_dir))):
        target = node.read(start, len(code))
        result = compare(code, target, relocations)
        records.append({"start": start, "end": start + len(code), "symbol": name, "source_offset": len(blob),
                        "target_sha256": sha(target), "source_body_sha256": sha(code), "relocations": relocations,
                        "destinations": destinations(node, start, target, relocations),
                        "comparison": {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes",
                                                              "raw_equal", "relocation_qualified")},
                        "other_difference_offsets": other_differences(code, target, relocations)})
        blob += code
    version = subprocess.check_output(["rustc", spec.toolchain, "--version"], text=True).strip()
    return {"work_item": spec.packet.name, "target": {"path": NODE, "sha256": SHA}, "rustc": version,
            "build": spec.build, "bodies_sha256": sha(blob), "sources": sources(spec), "records": records}, blob


def check(spec, node, doc, blob):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(doc["sources"] == sources(spec), "source digests")
    require(sha(blob) == doc["bodies_sha256"], "bodies digest")
    require([r["start"] for r in doc["records"]] == [s for s, _ in spec.targets], "claimed FDEs")
    offset, table = 0, {}
    for row, (_, pattern) in zip(doc["records"], spec.targets):
        start, end = row["start"], row["end"]
        require(node.fdes.get(start) == end, "FDE bounds")
        require(row["source_offset"] == offset and re.search(pattern, row["symbol"]), "record order or symbol")
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"] != (start in spec.unmatched), "bytes differ outside relocations")
        require(other_differences(code, target, row["relocations"]) == row["other_difference_offsets"], "recorded differences")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        require(destinations(node, start, target, row["relocations"]) == row["destinations"], "destinations")
        own = bindings(node, start, row["symbol"], row["relocations"], spec.anchors)
        table = merge(table, own) if own is not None else None
        require(table is not None, "one address per symbol, constants and anchors")
    require(offset == len(blob), "unclaimed bytes")
    for start, sites in spec.callers.items():
        require(node.calls_to(start) == sites, "callers of %#x" % start)
    return table


def controls(spec, node, doc, blob):
    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rename(bad):
        rows = [r for row in bad["records"] for r in row["relocations"] if not r["constant"]]
        others = [r["symbol"] for r in rows if plain(r["symbol"]) != plain(rows[0]["symbol"])]
        # With a single callee, point the relocation at the compared function itself (bound to its own FDE).
        rows[0]["symbol"] = others[0] if others else bad["records"][0]["symbol"]

    def literal(bad):
        row = next(r for row in bad["records"] for r in row["relocations"] if r["constant"])
        raw = bytearray.fromhex(row["constant"]["bytes"])
        raw[-1] ^= 1
        row["constant"]["bytes"] = raw.hex()

    masked = {r["offset"] + i for r in doc["records"][0]["relocations"] for i in range(4)}
    at = next(i for i in range(doc["records"][0]["end"] - doc["records"][0]["start"]) if i not in masked)
    flipped = blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1:]
    size = doc["records"][0]["end"] - doc["records"][0]["start"]
    flip = copy.deepcopy(doc)
    flip["bodies_sha256"], flip["records"][0]["source_body_sha256"] = sha(flipped), sha(flipped[:size])
    cases = {"target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
             "flipped body byte": (flip, flipped),
             "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
             "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=1)),
             "shorter extent": edit(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1)),
             "changed source": edit(lambda d: d["sources"].update({next(iter(d["sources"])): "0" * 64})),
             "missing record": edit(lambda d: d["records"].pop()),
             "callee renamed": edit(rename)}
    if any(r["constant"] for row in doc["records"] for r in row["relocations"]):
        cases["changed constant"] = edit(literal)
    for name, (bad, data) in cases.items():
        try:
            check(spec, node, bad, data)
        except ValueError as error:
            print("rejected: %s (%s)" % (name, error))
        else:
            raise SystemExit("negative control accepted: " + name)
    return len(cases)


def main(spec):
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true", help="write records.json and bodies.bin")
    parser.add_argument("--rebuild", action="store_true", help="rebuild in an empty directory and compare")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = Node()
    if args.generate or args.rebuild:
        with tempfile.TemporaryDirectory(prefix="rebuild-match-") as tmp:
            doc, blob = generate(spec, node, Path(tmp))
        if args.generate:
            (spec.packet / "bodies.bin").write_bytes(blob)
            (spec.packet / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    saved, body = json.loads((spec.packet / "records.json").read_text(encoding="utf-8")), (spec.packet / "bodies.bin").read_bytes()
    if args.rebuild:
        require((doc, blob) == (saved, body), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    table = check(spec, node, saved, body)
    if args.self_test:
        print("%d negative controls rejected" % controls(spec, node, saved, body))
    for r in saved["records"]:
        c = r["comparison"]
        print("%#x..%#x %d B, %d raw-equal, %d relocation bytes, %s" % (
            r["start"], r["end"], c["bytes"], c["raw_equal_bytes"], c["relocation_bytes"], r["symbol"]))
    for symbol, at in sorted(table.items(), key=lambda t: t[1]):
        print("symbol %#x %s" % (at, symbol))
    rows = [r["comparison"] for r in saved["records"]]
    print("constants compared: %d" % sum(1 for r in saved["records"] for q in r["relocations"] if q["constant"]))
    for r in saved["records"]:
        if r["other_difference_offsets"]:
            print("%#x unmatched same-extent candidate: %d bytes differ outside relocations at offsets %s" % (
                r["start"], len(r["other_difference_offsets"]), r["other_difference_offsets"]))
    print("PASS: %d FDEs, %d B compared, %d raw-equal, %d relocation bytes, %d other differences" % (
        len(rows), sum(r["bytes"] for r in rows), sum(r["raw_equal_bytes"] for r in rows),
        sum(r["relocation_bytes"] for r in rows), sum(len(r["other_difference_offsets"]) for r in saved["records"])))
    return 0
