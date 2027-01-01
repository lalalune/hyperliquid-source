#!/usr/bin/env python3
"""Independently reconcile #3920's FDE list, current windows and batch 9 calls. Static only."""
import argparse
import bisect
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import gzip
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

# Run from the repository root. Emission is explicit and never updates the byte registry.
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
W = Path("research/work-items")
OLD = W / "RE-007-node115-dex-registry-closure/records.json"
PREV = W / "RE-007-node115-dex-registry-function-inventory/inventory.json"
BATCH = W / "RE-007-node115-dex-registry-decode9-attribution/attribution.json"
OWNERS = W / "RE-001-node115-function-owners/owners.tsv.gz"
PAIR = W / "RE-007-node115-i3920-pair-a"
REG = Path("research/byte-windows.json")
BIN = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REVIEW = "f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c"
HIST = "42a0081a4573d2d320bd493baf903daecf3cabcb:research/catalogue/byte-coverage.json"
HIST_SHA = "169fe6461880b987f819be2689449e18a18e86fd15e0d73d1245510f461ec697"
INPUTS = {
    OLD: "2909866379601e18f472fb27bb5e0df22cb905516272ab2490f2ab842d23bc55",
    PREV: "8c5f0a71ff71319eab37aa9fd8dc4eb23fbb6a20e19180e150358b1af5069146",
    BATCH: "9ea023c1b25fef3b8af2d99d73ad48cdab76d15adc0e7bee925b261683bd1b4e",
    PAIR / "records.json": "f8b2432e288adf43002fae6102647b5458836fd3ddbdac657a71dd9655189c98",
    PAIR / "book.bin": "fd24981a8cb482901f72f1352b33c77852ba3bf1215a1c18c744d657221f8306",
    HERE / "legacy.tsv": "8f00312170253cf7ffe241cc127e3797dbcc296784746afc336f20e5802c55c4",
    HERE / "baseline.tsv": "687e2ea29fe5fc9a3c3393b8786a9ee4afcae01722193247acf9cda868581347",
}
DEX = "dex-registry"
FIELDS = {0x2bac580, 0x44643f0, 0x5479010}
PRICE = {0x2bf2a60, 0x54cf1b0}
BOOKS = {0x23e6390, 0x38cca40}
DECODERS = {0x1c31270, 0x1e14ba0, 0x4ae7bd0}
PENDING = BOOKS | DECODERS | {0x3c48b40}
LARGE = {0x54a9c70, 0x54b66b0, 0x2bdf8f0, 0x28cd7a0, 0x538cd30, 0x5397b50}
MEDIAN = {0x18cee20, 0x19ada30, 0x30f0ee0, 0x334d170, 0x4b68980, 0x4c17d60}
FREEZE = {0x2bee670, 0x54c9a90, 0x54c9b80}
WRITERS = {0x2895bb0, 0x4201050, 0x535f0d0}
VAULT = {0x2bef4a0, 0x54cb650, 0x54cb960}
OPERATIONS = {0x4469de0, 0x45294a0, 0x448cad0, 0x469e2e0}
CROSS = {0x448cd50, 0x44d9510, 0x3c42130, 0x447edf0, 0x446bf60}
FOCUS = (OPERATIONS | CROSS | FIELDS | PRICE | PENDING | LARGE | MEDIAN | FREEZE | WRITERS | VAULT |
         {0x37c1a00, 0x446a8e0, 0x44ad030, 0x4bf7ee0, 0x4aeb2f0})
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, loads_evidence, require  # noqa: E402
from catalogue import owner  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402


# Keep ordinary verification stable as other workers register unrelated windows.
# Use one git process for the large shard set and keep only one shard at a time.
class Snapshot:
    def __init__(self):
        self.proc = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, path):
        name = str(path)
        require(not Path(name).is_absolute() and ".." not in Path(name).parts and
                "\n" not in name and "\r" not in name, "bad snapshot path")
        self.proc.stdin.write(f"{REVIEW}:{name}\n".encode())
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if header[-1:] == [b"missing"]:
            # Retry against the same immutable commit if a concurrent repack moved a packfile.
            return subprocess.check_output(["git", "cat-file", "blob", f"{REVIEW}:{name}"])
        require(len(header) == 3 and header[1] == b"blob", f"invalid snapshot object {name}: {header!r}")
        raw = self.proc.stdout.read(int(header[2]))
        require(self.proc.stdout.read(1) == b"\n", "short snapshot file")
        return raw

    def close(self):
        self.proc.stdin.close()
        self.proc.stdout.close()
        require(self.proc.wait() == 0, "git cat-file failed")


snapshot = None


def read(path):
    if snapshot is not None and Path(path) != BIN:
        return snapshot.read(path)
    path = Path(path).resolve()
    require(path.is_relative_to(ROOT), "external file")
    return path.read_bytes()


def table(head, rows):
    buf = io.StringIO()
    out = csv.writer(buf, delimiter="\t", lineterminator="\n")
    out.writerow(head.split())
    out.writerows(rows)
    return buf.getvalue()


def rows(text):
    return list(csv.DictReader(io.StringIO(text), delimiter="\t"))


def fmt(values):
    return ",".join(map(str, sorted(set(values)))) or "-"


def counts(starts, ends):
    return {"count": len(starts), "bytes": sum(ends[s] - s for s in starts)}


def u32rel(data, at, va):
    return va + 4 + struct.unpack_from("<i", data, at)[0]


class Target:
    def __init__(self):
        data = read(BIN)
        require(digest(data) == SHA, "wrong target")
        sec = sections(data)
        _, fdes = eh_frame_records(data, sec)
        self.end = {f["start"]: f["end"] for f in fdes}
        self.starts = sorted(self.end)
        require(len(self.starts) == len(fdes), "duplicate FDE")
        mapped = {s["name"]: s for s in sec}
        def extract(name):
            s = mapped[name]
            return s["address"], data[s["offset"]:s["offset"] + s["size"]]
        self.base, self.code = extract(".text")
        _, relocs = extract(".rela.dyn")
        self.slots = {p: to for p, kind, to in struct.iter_unpack("<QQq", relocs)
                      if kind & 0xffffffff == 8}
        rb, ro = self.rodata = extract(".rodata")
        db, dr = self.relro = extract(".data.rel.ro")
        self.locations = {}
        for p, to in self.slots.items():
            if not (0 <= p-db <= len(dr)-24 and 0 <= to-rb < len(ro)):
                continue
            if p+8 in self.slots or p+16 in self.slots:
                continue
            length, line, col = struct.unpack_from("<QII", dr, p-db+8)
            if 4 <= length <= 256 and 1 <= line <= 50000 and 1 <= col <= 5000:
                raw = ro[to-rb:to-rb+length]
                if raw.endswith(b".rs") and all(32 <= b < 127 for b in raw):
                    self.locations[p] = (raw.decode("ascii"), line, col)
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def span(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and va < self.end[self.starts[i]]:
            return self.starts[i]

    def body(self, start):
        a, b = start-self.base, self.end[start]-self.base
        require(0 <= a < b <= len(self.code), f"invalid .text interval {start:#x}")
        return self.code[a:b]

    def frames(self, candidates):
        # Byte hits are probes only. Reject anything off an instruction boundary.
        for s, hits in candidates.items():
            for va, n, op, args in self.cs.disasm_lite(self.body(s), s):
                if va in hits:
                    yield s, va, n, op, args, hits[va]

    def references(self, selected):
        candidates = defaultdict(dict)
        for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", self.code):
            i = m.start()
            loc = u32rel(self.code, i+3, self.base+i+3)
            if loc not in self.locations:
                continue
            s = self.span(self.base+i)
            if s is not None and (s in selected or self.locations[loc][0].startswith("l1/src/dex_registry/")):
                candidates[s][self.base+i] = loc
        refs = defaultdict(dict)
        for s, va, n, op, args, loc in self.frames(candidates):
            if n == 7 and op == "lea" and "[rip" in args:
                refs[s][va] = loc
        return refs

    def inbound(self, selected):
        candidates = defaultdict(dict)
        raw = self.code
        for m in re.finditer(rb"(?=\xe8|\xe9|\xff[\x15\x25])", raw):
            i = m.start()
            field = i + (2 if raw[i] == 0xff else 1)
            if field + 4 > len(raw):
                continue
            to = u32rel(raw, field, self.base+field)
            slot = to if raw[i] == 0xff else None
            if slot:
                to = self.slots.get(slot)
            if to not in selected:
                continue
            s = self.span(self.base+i)
            if s is not None and s != to:
                candidates[s][self.base+i] = (to, slot)
        incoming = defaultdict(list)
        for s, va, n, op, _, (to, slot) in self.frames(candidates):
            if n == (6 if slot else 5) and op in ("call", "jmp"):
                incoming[to].append((s, va, op, slot))
        return incoming


def baseline(original, end, history):
    path = HERE / "baseline.tsv"
    old = rows(path.read_text())
    starts = {int(r["start"], 16) for r in old}
    require(all(end[int(r["start"], 16)] == int(r["end"], 16) for r in old), "historical extent")
    require(starts <= original and len(starts) == len(old) == 116 and
            counts(starts, end)["bytes"] == 62162, "historical comparison set")
    if history:
        raw = subprocess.check_output(["git", "show", HIST])
        require(digest(raw) == HIST_SHA, "historical catalogue digest")
        windows = json.loads(raw)["windows"]
        registered = [x for x in windows if x["target"] == "node115" and x["start"] in original]
        legacy = table("start end id raw_equal", (
            (hex(x["start"]), hex(x["end"]), x["id"], int(x["raw_equal"]))
            for x in sorted(windows, key=lambda x: x["start"])
            if x["target"] == "node115" and x["component"] == DEX and not x.get("dependency")))
        require(legacy == (HERE / "legacy.tsv").read_text(), "historical DEX rows")
        out = table("start end component id", (
            (hex(x["start"]), hex(x["end"]), x["component"], x["id"])
            for x in sorted(registered, key=lambda x: x["start"])))
        require(out == path.read_text(), "historical catalogue join")
        print("historical catalogue verified", HIST_SHA)
    return starts


def census(t, history=False):
    d = loads_evidence(read(OLD))
    require(d["target_binary"]["sha256"] == SHA, "old target")
    locations = {int(i["va"], 16): (i["file"], i["line"], i["col"]) for i in d["locations"]}
    require(locations == {k: v for k, v in t.locations.items() if v[0].startswith("l1/src/dex_registry/")},
            "DEX Locations")
    callers = d["dex_registry_location_fdes"]
    business = d["dex_registry_business_fdes"]
    old = {int(r["start"], 16) for r in callers + business}
    require(len(old) == len(callers) + len(business) == 393 and
            all(t.end[int(x["start"], 16)] == int(x["end"], 16) for x in callers + business), "old FDEs")
    registered = baseline(old, t.end, history)
    refs = t.references(old | FOCUS)
    actual = {s: set(r.values()) & locations.keys() for s, r in refs.items() if set(r.values()) & locations.keys()}
    expected = {int(x["start"], 16): {int(y, 16) for y in x["locations"]} for x in callers}
    require(actual == expected, "DEX Location xrefs")
    spec = loads_evidence(read("research/components.json"))
    @lru_cache(None)
    def component(path):
        if path.startswith("z_forks/bincode-fork/src/"):
            return owner("bincode_fork/" + path.split("/src/", 1)[1], spec["components"])
        if path.split("/", 1)[0] in spec["known_first_party_crates"]:
            return owner(path.replace("/src/", "/", 1), spec["components"])
    paths = {s: {p: component(t.locations[p][0]) for p in set(r.values())} for s, r in refs.items()}
    shared = {s for s in old - registered if set(paths.get(s, {}).values()) - {DEX, None}}
    alone = old - registered - shared
    require(counts(shared, t.end) == {"count": 143, "bytes": 838111} and
            counts(alone, t.end) == {"count": 134, "bytes": 291760}, "historical split")
    return {"shared": shared, "dex-only": alone, "compared": registered}, paths, refs


def selected_windows(interested):
    registry = loads_evidence(read(REG))
    require(registry["targets"]["node115"] == {"path": str(BIN), "sha256": SHA}, "registry image")
    files = [str(REG), *registry["shards"]]
    require(len(set(files)) == len(files), "duplicate shard")
    ids, starts, windows = set(), {}, {}
    for fname in files:
        shard = registry if fname == str(REG) else loads_evidence(read(fname))
        require(shard["schema_version"] == 1, "shard version")
        for w in shard["windows"]:
            if w["target"] != "node115":
                continue
            s = w["start"]
            require(s not in starts and w["id"] not in ids, f"duplicate registration {s:#x}")
            starts[s] = (w["end"], w["component"], w.get("dependency"))
            ids.add(w["id"])
            if s in interested or w["component"] == DEX:
                windows[s] = dict(w, shard=fname)
    check_intervals(starts)
    return windows, starts, registry["evidence_sha256"]


def check_intervals(starts):
    limit = 0
    for s, (e, _, _) in sorted(starts.items()):
        require(limit <= s < e, f"overlap or invalid span {s:#x}")
        limit = e


class Replay:
    def __init__(self, t, pins):
        self.t, self.pins = t, pins
        self.authenticated = set()

    @lru_cache(8)
    def data(self, path):
        raw = read(path)
        require(self.pins.get(path) == digest(raw), f"bad evidence digest {path}")
        self.authenticated.add(path)
        return raw

    @lru_cache(5)
    def doc(self, path):
        return loads_evidence(self.data(path))

    def verify(self, w):
        s, e = w["start"], w["end"]
        require(self.t.end.get(s) == e, f"not an exact FDE {s:#x}")
        b = self.t.body(s)
        require(digest(b) == w["target_body_sha256"], f"target {s:#x}")
        if w["evidence"] not in self.authenticated:
            self.data(w["evidence"])
        src = w["source"]
        v = self.data(src["path"])
        require(src["encoding"] in ("binary", "hex"), "source encoding")
        if src["encoding"] == "hex":
            v = bytes.fromhex(v.decode("ascii"))
        offset = src.get("offset", 0)
        n = src.get("length", len(b))
        require(0 <= offset < offset+n <= len(v), "source extent")
        v = v[offset:offset+n]
        require(digest(v) == src["body_sha256"], f"source {s:#x}")
        ref = w.get("relocations")
        if w.get("comparison_mode") == "extent-mismatch":
            require(not ref and len(v) != len(b), "invalid size mismatch")
            return {"status": "extent"}, [], ""
        require(w.get("comparison_mode", "offset-aligned") == "offset-aligned", "comparison mode")
        rels, symbol = [], ""
        if ref:
            ptr = ref["pointer"]
            rels = self.doc(ref["path"])
            for i, key in enumerate(ptr):
                if i == 2 and key == "relocations" and ptr[0] in ("windows", "records"):
                    if ptr[0] == "records" or "TupleVisitor<" in rels.get("symbol", "") or s in FIELDS:
                        require((rels.get("start"), rels.get("end")) == (s, e), "cross-record mask")
                    if ptr[0] == "records":
                        require((rels.get("source_offset"), rels.get("source_body_sha256"))
                                == (offset, src["body_sha256"]), "source mask")
                    symbol = rels.get("symbol", "")
                rels = rels[key]
            if isinstance(rels, dict):
                rels = [rels]
        result = compare(v, b, rels)
        result["status"] = ("raw" if result["raw_equal"] else "relocated" if result["relocation_qualified"]
                            else "different")
        return result, rels, symbol


def old_decisions(t):
    data = loads_evidence(read(PREV))
    require(data["target_sha256"] == SHA, "inventory target")
    prev = {i["start"]: i["decision"] for i in data["rows"]}
    require(len(prev) == len(data["rows"]) == 1236 and
            all(t.end[i["start"]] == i["end"] for i in data["rows"]), "inventory extent")
    require({s for s, d in prev.items() if d == "registry"} == PENDING - {0x38cca40}, "prior open set")
    return prev


def batch_rows(t):
    doc = loads_evidence(read(BATCH))
    require(doc["target_sha256"] == SHA, "batch target")
    checks = {r["start"]: r for r in doc["row_visitors"]}
    require(len(checks) == len(doc["row_visitors"]) == 17, "batch visitors")
    for s, r in checks.items():
        body = t.body(s)
        require(len(body) == 490 and t.end[s] == r["end"], "visitor extent")
        instructions = {va: (n, op) for va, n, op, _ in t.cs.disasm_lite(body, s)}
        for at, field in [(0x9e, "element_decoder"), (0x10d, "map_builder")]:
            require(instructions.get(s+at) == (5, "call"), "visitor instruction")
            check_call(body, s, at, r[field])
    return checks


def check_call(body, s, at, dest):
    require(body[at] == 0xe8 and u32rel(body, at+1, s+at+1) == dest, f"wrong call at {s+at:#x}")


def visitors(checks, windows, results):
    out = []
    for s, old in sorted(checks.items()):
        a, b = old["element_decoder"], old["map_builder"]
        require(all(windows[x]["component"] == "foundation" and results[x][0]["relocation_qualified"]
                    for x in (s, a, b)), "visitor, decoder or builder")
        require(windows[a].get("dependency") == "vendored-crates" and not windows[s].get("dependency"),
                "decoder dependency")
        require({159, 270} <= {r["offset"] for r in results[s][1] if
                                r.get("type", r.get("kind")) == 4 and r["addend"] == -4}, "visitor relocation")
        symbol = results[a][2]
        require("TupleVisitor<" in symbol and old["element_symbol"] in (None, symbol), "decoder symbol")
        out.append((hex(s), hex(s+0x9e), hex(a), hex(s+0x10d), hex(b), results[s][0]["status"],
                    results[a][0]["status"], results[b][0]["status"], symbol.split("TupleVisitor<", 1)[1][:-2]))
    require(len({windows[s]["source"]["body_sha256"] for s in checks}) == 1, "visitor common source")
    for group in (FIELDS, PRICE):
        require(len({windows[s]["source"]["body_sha256"] for s in group}) == 1 and
                all(windows[s]["component"] == DEX and results[s][0]["relocation_qualified"] for s in group),
                "common body or ownership")
    return table("visitor element_site decoder builder_site builder visitor_match decoder_match builder_match compiler_tuple", out)


def book_pair(t):
    raw = read(PAIR / "book.bin")
    doc = loads_evidence(read(PAIR / "records.json"))
    require(doc["target_sha256"] == SHA and {x["start"] for x in doc["records"]} == BOOKS, "book pair")
    for x in doc["records"]:
        s = x["start"]
        b = t.body(s)
        require(digest(b) == x["target_body_sha256"] and digest(raw) == x["source_body_sha256"] and
                t.end[s] == x["end"], "constructor")
        result = compare(raw, b, x["relocations"])
        require(result["relocation_qualified"] and not result["raw_equal"], "alternate constructor")
        print(f"pair-a {s:#x} {result['raw_equal_bytes']}/{len(b)} raw, {result['non_relocation_bytes']} outside fields")


def landmarks(t, refs, incoming):
    # These are strings reached by the function, never the adjacent concatenated suffix.
    expected = {s: [b"limits", b"schema", b"hip3_backstop_liquidator_state"] for s in DECODERS}
    expected[0x4469de0] = [b"too many perp DE", b"duplicate perp D", b"Collateral asset"]
    expected[0x45294a0] = [b"reserve deployme", b"no reserve deplo"]
    expected[0x469e2e0] = [b"duplicate sub-de", b"cannot set deplo", b"too many sub-dep"]
    expected[0x4bf7ee0] = [b"state2", b"latest_block2", b"is_initialized", b"l1_to_evm_native_token_queue"]
    expected[0x3c48b40] = [b"deployer trading fee share", b"szDecimals too large", b"unexpected second token"]
    rb, ro = t.rodata
    out = []
    for s, names in sorted(expected.items()):
        b = t.body(s)
        seen = set()
        for va, n, op, args in t.cs.disasm_lite(b, s):
            if op not in ("lea", "movups") or "[rip" not in args or n != 7:
                continue
            to = u32rel(b, va-s+n-4, va+n-4)
            if not rb <= to < rb+len(ro):
                continue
            for key in names:
                if ro.startswith(key, to-rb):
                    out.append((hex(s), hex(va), hex(to), key.decode()))
                    seen.add(key)
        require(seen == set(names), f"literal anchors {s:#x}")
    require({i[0] for i in incoming[0x3c48b40]} == {0x2c54de0, 0x55c7640, 0x55c78a0}, "deployment callers")
    require({i[0] for i in incoming[0x44ad030]} == VAULT, "vault dispatch")
    for s in LARGE:
        paths = [t.locations[loc][0] for loc in refs[s].values()]
        require("l1/src/action/vote_global.rs" in paths or paths.count("l1/src/exchange/begin_block.rs") == 5,
                f"exchange inliner {s:#x}")
    check_call(t.body(0x4bf7ee0), 0x4bf7ee0, 0x4bf8141-0x4bf7ee0, 0x4aeb2f0)
    for s, slot, n in [(0x4469de0, 0x64e7c28, 6), (0x45294a0, 0x64e7c50, 3), (0x448cad0, 0x64e7c68, 3)]:
        require(t.slots.get(slot) == s and len(incoming[s]) == n and
                all(edge[3] == slot for edge in incoming[s]), "row GOT")
    require({i[1] for i in incoming[0x448cad0]} == {0x2c4a7ef, 0x55afbcd, 0x55b58cd}, "row apply")
    require(incoming[0x469e2e0] == [(0x448cad0, 0x448cb46, "call", None)], "row change loop")
    base, data = t.relro
    for slot, s, tag in [(0x646e558, 0x38e06a0, 0x802), (0x646e658, 0x38e5070, 0x80a),
                         (0x646e6f8, 0x38e2e10, 0x80f)]:
        require(int.from_bytes(data[slot-base-24:slot-base-4], "big") == tag, "precompile address")
        require(not incoming[s] and t.slots[slot] == s, "indirect precompile")
    return table("start site data_va referenced_prefix", out)


def static_outputs(t, old, paths, refs, incoming):
    out = []
    for s in sorted(paths):
        for p, component in sorted(paths[s].items()):
            if not component:
                continue
            name, line, col = t.locations[p]
            sites = [hex(va) for va, value in refs[s].items() if value == p]
            out.append((hex(s), hex(p), component, name, line, col, fmt(sites)))
    sites = [(hex(dest), hex(s), hex(va), op, hex(slot) if slot else "-")
             for dest in sorted(incoming) for s, va, op, slot in sorted(incoming[dest])]
    for k, starts in old.items():
        print(f"historical {k}", counts(starts, t.end))
    return {"locations.tsv": table("start location component path line column lea_sites", out),
            "inbound.tsv": table("destination caller site opcode slot", sites),
            "anchors.tsv": landmarks(t, refs, incoming)}


# Independently reviewed inclusions and exclusions. These are body-level routing
# decisions for #3920, not edits to the ownership of a registered byte window.
INDIRECT = {0x38e06a0, 0x38e2e10, 0x38e5070}
SPECIFIC = {0x2a88650: "assets", 0x2c32960: "assets", 0x555d440: "action-dispatch",
            0x5589950: "assets", 0x558a600: "assets", 0x55f7e00: "action-dispatch",
            0x57ccf00: "orderbook"}


def route(s, prior, w, lead):
    if s in LARGE:
        return "review:exchange"
    if s in INDIRECT or s == 0x4bf7ee0:
        return "review:evm"
    if s in SPECIFIC:
        return "review:" + SPECIFIC[s]
    if s in OPERATIONS:
        return "operation:" + DEX
    if s in CROSS and not w:
        if s in (0x448cd50, 0x44d9510):
            return "boundary:unassigned"
        return "boundary:risk"
    if s in PENDING or s in PRICE | FIELDS | WRITERS or s in {0x37c1a00, 0x446a8e0}:
        return "review:" + DEX
    if s in FREEZE | MEDIAN | VAULT | {0x40d4800}:
        return "conflict:" + ("bridge" if s in FREEZE else "oracle" if s in MEDIAN | {0x40d4800} else "vaults")
    if w:
        return "registered:" + w["component"] + ("/dependency" if w.get("dependency") else "")
    if prior.startswith("callers:") or prior == "dependency":
        return prior
    require(lead.startswith("component:") and lead != "component:" + DEX, f"unreviewed row {s:#x}")
    return "lead:" + lead.split(":", 1)[1]




def open_edges(t, owned, starts):
    """Open direct targets. Report unresolved indirect instructions separately."""
    opened, deferred, all_targets = defaultdict(list), [], set()
    for s in sorted(owned):
        raw = t.body(s)
        for site, n, op, _ in t.cs.disasm_lite(raw, s):
            if op not in ("call", "jmp"):
                continue
            i = site - s
            slot = to = None
            if n == 5 and raw[i] in (0xe8, 0xe9):
                to = u32rel(raw, i+1, site+1)
            elif n == 6 and raw[i:i+2] in (b"\xff\x15", b"\xff\x25"):
                slot = u32rel(raw, i+2, site+2)
                to = t.slots.get(slot)
            elif n == 2 and raw[i] == 0xeb:
                continue
            if to is not None and s <= to < t.end[s]:
                continue
            if to not in t.end:
                deferred.append((hex(s), hex(site), op))
                continue
            all_targets.add(to)
            if to not in starts:
                opened[to].append((s, site, op, slot))
    print(f"outbound {len(all_targets)} distinct FDE starts, {len(opened)} open, "
          f"{len(deferred)} unclassified call/jump sites")
    return opened


def rust_sources(path):
    if snapshot is not None:
        names = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", "-z", REVIEW, "--", path])
        return [Path(name) for name in names.decode().split("\0") if name.endswith(".rs")]
    require(Path(path).is_dir(), "implementation path " + path)
    return sorted(Path(path).rglob("*.rs"))


def screen(t, selected, starts, leads):
    # This is an extra search set, not automatic first-party credit.
    owned = {s for s, (_, c, dep) in starts.items() if c == DEX and not dep}
    ordered = sorted(starts)
    bracket = {}
    for s in t.starts:
        if s in starts:
            continue
        i = bisect.bisect_left(ordered, s)
        if 0 < i < len(ordered) and ordered[i-1] in owned and ordered[i] in owned:
            bracket[s] = (ordered[i-1], ordered[i])
    paths = loads_evidence(read("research/components.json"))["components"]
    source = defaultdict(set)
    for path in next(c for c in paths if c["id"] == DEX)["implementation_paths"]:
        for rs in rust_sources(path):
            if "target" in rs.parts:
                continue
            for va in re.findall(r"\b0x[0-9a-fA-F]{7,8}\b", read(rs).decode()):
                s = int(va, 16)
                if s in t.end:
                    source[s].add(str(rs))
    edges = open_edges(t, owned, starts)
    output = []
    for s in sorted(bracket.keys() | source.keys() | edges.keys()):
        pair = bracket.get(s)
        enrolled = "in-union" if s in selected else "outside"
        owner_name = starts[s][1] if s in starts else "-"
        if s in starts and starts[s][2]:
            owner_name += "/" + starts[s][2]
        calls = [f"{c:#x}@{site:#x}" for c, site, *_ in edges.get(s, [])]
        output.append((hex(s), hex(t.end[s]), enrolled, owner_name, leads.get(s) or "-",
                       fmt(map(hex, pair)) if pair else "-", fmt(source.get(s, ())), fmt(calls)))
    for name, group in [("bracketed", bracket), ("source", source), ("open-callees", edges)]:
        print(name, len(group), "outside union and unregistered", len(group.keys() - selected - starts.keys()))
    return table("start end prior_union registered re001 brackets rust_sources dex_caller_at_site", output)


def shared_routes(t, group, paths, incoming, snapshot):
    """One work allocation per historical shared FDE, separate from comparison ownership."""
    table_rows = []
    for r in rows(snapshot):
        s = int(r["start"], 16)
        if s not in group:
            continue
        outside = {k for k in paths[s].values() if k and k != DEX}
        evidence = {t.locations[p][0] for p, component in paths[s].items() if component in outside}
        route_name = r["review"]
        if "+" in route_name:
            if "exchange" in outside:
                route_name = "body:exchange"
            elif r["registered_callers"] == "orderbook" or "orderbook" in outside:
                route_name = "body:orderbook" if "orderbook" in outside else "caller:orderbook"
            elif "risk" in outside:
                route_name = "body:risk"
            elif outside == {"assets"}:
                route_name = "body:assets"
            else:
                raise ValueError(f"no single shared assignment {s:#x}")
        proposed = route_name.split(":", 1)[1].split("/", 1)[0]
        require(proposed != DEX or r["registered"] == DEX, "inlining gave DEX credit")
        table_rows.append((hex(s), r["size"], proposed, route_name.split(":")[0], fmt(evidence),
                           fmt(hex(c) for c, *_ in incoming[s]), r["registered"]))
    require(len(table_rows) == len(group), "missing shared route")
    return table("start size allocation basis foreign_files direct_callers registered", table_rows)


def report(t, old, prev, incoming, windows, starts, results, selected, paths, legacy):
    historical = {s: name for name, group in old.items() for s in group}
    # The Git object is an LFS pointer. Use only the digest-pinned local materialization.
    gzipped = OWNERS.read_bytes()
    require(digest(gzipped) == "37cdb288399fb1639e04582777900bd48b0117839f037353795ad4e49df4a798",
            "RE-001 seed")
    with gzip.open(io.BytesIO(gzipped), "rt") as f:
        leads = {int(r["start_va"], 16): r["owner"] for r in csv.DictReader(f, delimiter="\t")}
    def registered(s):
        if s not in starts:
            return "-"
        _, component, dep = starts[s]
        return component + ("/" + dep if dep else "")
    inventory, replay = [], []
    for s in sorted(selected | windows.keys()):
        w = windows.get(s)
        metric = results[s][0] if w else {}
        prior = prev.get(s, "-")
        lead = leads.get(s, "")
        callers = fmt(registered(c) for c, *_ in incoming[s] if c in starts)
        inventory.append((hex(s), hex(t.end[s]), t.end[s]-s, historical.get(s, "-"), int(s in legacy), prior,
                          lead or "-", registered(s), metric.get("status", "-"),
                          route(s, prior, w, lead), callers if s in historical or s in FOCUS else "n/a"))
        if w:
            replay.append((hex(s), w["id"], w["shard"], w["target_body_sha256"], w["source"]["body_sha256"],
                           metric.get("raw_equal_bytes", "-"), metric.get("relocation_bytes", "-"),
                           fmt(metric.get("non_relocation_difference_offsets", []))))
    summary = {"target_sha256": SHA, "selected": len(inventory), "replayed": len(replay)}
    owned = {s for s, w in windows.items() if w["component"] == DEX and not w.get("dependency")}
    deps = {s for s, w in windows.items() if w["component"] == DEX and w.get("dependency")}
    def statistics(group):
        return {**counts(group, t.end), "raw_equal_bytes": sum(results[s][0].get("raw_equal_bytes", 0) for s in group),
                "matches": dict(Counter(results[s][0]["status"] for s in group))}
    summary["legacy_476"] = dict(Counter(registered(s) for s in legacy))
    print("original first-party 476 allocated", summary["legacy_476"])
    summary["first_party"] = statistics(owned)
    summary["dependencies"] = statistics(deps)
    summary["unregistered_dex"] = [hex(s) for s in sorted(PENDING - windows.keys())]
    summary["unqualified_dex"] = [hex(s) for s in sorted(owned)
                                  if results[s][0]["status"] not in ("raw", "relocated")]
    summary["added_first_party"] = [hex(s) for s in sorted(owned - prev.keys())]
    summary["direct_operations_missing_from_previous"] = [hex(s) for s in sorted(OPERATIONS - prev.keys())]
    summary["direct_operations_unregistered"] = [hex(s) for s in sorted(OPERATIONS - windows.keys())]
    summary["registered_plus_prior_and_reviewed_open"] = counts(owned | ((PENDING | OPERATIONS) - windows.keys()), t.end)
    summary["registered_plus_prior_open"] = counts(owned | (PENDING - windows.keys()), t.end)
    summary["historical"] = {k: {"total": counts(group, t.end), "dex": counts(group & owned, t.end),
                                  "registered": counts(group & windows.keys(), t.end),
                                  "absent_from_previous": counts(group - prev.keys(), t.end)}
                             for k, group in old.items()}
    print("reviewed additional open", summary["direct_operations_unregistered"])
    print("live first-party", summary["first_party"], "dependencies", summary["dependencies"])
    print("unregistered", summary["unregistered_dex"], "unqualified", summary["unqualified_dex"])
    data = table("start end size original legacy476 previous re001 registered match review registered_callers", inventory)
    return {"inventory.tsv": data,
            "screen.tsv": screen(t, selected | windows.keys(), starts, leads),
            "shared.tsv": shared_routes(t, old["shared"], paths, incoming, data),
            "replay.tsv": table("start id shard target_sha256 source_sha256 raw_equal masked non_field_differences", replay),
            "summary.json": json.dumps(summary, indent=2, sort_keys=True) + "\n"}


def controls(t, checks, results, windows, replay, refs, incoming):
    def reject(fn, message):
        try:
            fn()
        except ValueError as exc:
            require(message in str(exc), "wrong failure " + str(exc))
            return
        raise ValueError("accepted control " + message)
    s = 0x27f4580
    for va in checks:
        row = windows[va]
        src = row["source"]
        raw = replay.data(src["path"])[src["offset"]:src["offset"]+490]
        b = t.body(va)
        rels = results[va][1]
        corrupt = bytes([raw[0] ^ 1]) + raw[1:]
        require(not compare(corrupt, b, rels)["relocation_qualified"], "accepted non-field mutation")
        for at, field in [(0x9e, "element_decoder"), (0x10d, "map_builder")]:
            expected = checks[va][field]
            other = next(r[field] for r in checks.values() if r[field] != expected)
            changed = bytearray(b)
            struct.pack_into("<i", changed, at+1, other-va-at-5)
            require(compare(raw, changed, rels)["relocation_qualified"], "redirect must stay inside mask")
            reject(lambda: check_call(changed, va, at, expected), "wrong call")
            without = [r for r in rels if r["offset"] != at+1]
            require(not compare(raw, b, without)["relocation_qualified"], "removed mask invisible")
    reject(lambda: check_intervals({s: (s+490, "", ""), s+1: (s+491, "", "")}), "overlap")
    reject(lambda: replay.verify(dict(windows[s], end=s+489)), "exact FDE")
    reject(lambda: replay.verify(dict(windows[s], target_body_sha256="0"*64)), "target")
    reject(lambda: replay.verify(dict(windows[s], source=dict(windows[s]["source"], body_sha256="0"*64))), "source")
    reject(lambda: visitors(checks, {**windows, s: dict(windows[s], component=DEX)}, results), "visitor")
    for s in OPERATIONS:
        bad = dict(incoming)
        bad[s] = incoming[s][1:]
        reject(lambda: landmarks(t, refs, bad), "row ")
    print("controls rejected 4 missing DEX operation callsites")
    print("controls rejected 34 in-mask call redirects, 34 removed masks, 17 non-field flips,")
    print("  overlap, extent, target digest, source digest and visitor owner mutations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true", help="check 116 historical rows against the git blob")
    parser.add_argument("--static", action="store_true", help="ELF, old scope and batch callsites only")
    parser.add_argument("--self-test", action="store_true", help="run additional negative controls")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--emit", type=Path, help="write a new snapshot into an explicit directory")
    mode.add_argument("--live", action="store_true", help="show changes since snapshot without writing")
    args = parser.parse_args()
    if args.static and args.self_test:
        parser.error("controls require the registry")
    global snapshot
    if not args.live and not args.emit and not args.static:
        snapshot = Snapshot()
    try:
        run(args)
    finally:
        if snapshot:
            snapshot.close()
            snapshot = None


def run(args):
    print("Linux x86-64 #115", SHA, "capstone", capstone.__version__)
    for path, sha in INPUTS.items():
        raw = path.read_bytes() if path.parent == HERE else read(path)
        require(digest(raw) == sha, f"changed seed {path.name}")
    t = Target()
    old, paths, refs = census(t, args.history)
    previous = old_decisions(t)
    checks = batch_rows(t)
    book_pair(t)
    old_starts = set.union(*old.values())
    incoming = t.inbound(old_starts | FOCUS)
    output = static_outputs(t, old, paths, refs, incoming)
    print("batch9 17 visitors / 34 direct call targets verified")
    if not args.static:
        batch = {r[k] for r in checks.values() for k in ("start", "element_decoder", "map_builder")}
        previous_dex = rows((HERE / "legacy.tsv").read_text())
        legacy = {int(r["start"], 16) for r in previous_dex}
        require(len(previous_dex) == len(legacy) == 476 and sum(int(r["raw_equal"]) for r in previous_dex) == 190
                and all(t.end[int(r["start"], 16)] == int(r["end"], 16) for r in previous_dex), "historical 476")
        selected = old_starts | FOCUS | previous.keys() | batch | legacy
        windows, starts, pins = selected_windows(selected)
        replay = Replay(t, pins)
        results = {s: replay.verify(x) for s, x in windows.items()}
        print(f"replayed {len(results)} rows using {len(replay.authenticated)} authenticated evidence files")
        output["batch9.tsv"] = visitors(checks, windows, results)
        output.update(report(t, old, previous, incoming, windows, starts, results, selected, paths, legacy))
        if args.self_test:
            controls(t, checks, results, windows, replay, refs, incoming)
    for name, text in sorted(output.items()):
        print(digest(text.encode()), name)
        if args.emit:
            args.emit.mkdir(exist_ok=True, parents=True)
            (args.emit / name).write_text(text)
        elif args.live:
            before = (HERE / name).read_text()
            if text != before:
                print("changed", name)
                if name == "inventory.tsv":
                    prior = {r["start"]: r for r in rows(before)}
                    current = {r["start"]: r for r in rows(text)}
                    for s in sorted(prior.keys() | current.keys()):
                        if prior.get(s) != current.get(s):
                            print("row", s, current.get(s, "removed"))
        else:
            require((HERE / name).read_text() == text, f"snapshot drift in {name}, use --live")
    print("PASS")


if __name__ == "__main__":
    main()
