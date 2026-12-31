#!/usr/bin/env python3
"""Place compiled data objects of node #115 that staking code reads. Static; nothing is executed.

compiled.json holds unmodified compiler output of the builds in steps.tsv: the complete body and relocations of each
matched function ("owners") and the complete input section, mergeable entry or string entry of each object they name.
  place.py --check      replay compiled.json against the target and compare with records.json, placed.bin and the shard
  place.py --write      the same, but store records.json and placed.bin (objects other shards already hold are left out)
  place.py --register   write the shard and pin it in research/data-windows.json (run under the landing lock)
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

NAME = "RE-008-node115-staking-data-objects"
PACKET = "research/work-items/" + NAME
SHARD = "research/data-windows/five-staking-1225-data.json"
INDEX = "research/data-windows.json"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WIDTH = {1: 8, 2: 4, 4: 4, 9: 4, 41: 4, 42: 4, 10: 4, 11: 4, 20: 4, 26: 4}
# Component of an object that functions of other components name more often than staking functions (README, "Components").
OWNERS = json.loads((HERE / "owners.json").read_text()) if (HERE / "owners.json").is_file() else {}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(self.data) == SHA256, "wrong target")
        shoff = struct.unpack_from("<Q", self.data, 40)[0]
        es, n, sx = struct.unpack_from("<HHH", self.data, 58)
        raw = [struct.unpack_from("<IIQQQQIIQQ", self.data, shoff + i * es) for i in range(n)]
        name = lambda o: self.data[raw[sx][4] + o:self.data.index(b"\0", raw[sx][4] + o)].decode()
        self.secs = [(s[3], s[3] + s[5], s[4], name(s[0]), s[1]) for s in raw if s[3]]
        self.rel = {}
        for lo, hi, off, nm, _ in self.secs:
            if nm == ".rela.dyn":
                for o, i, a in struct.iter_unpack("<QQq", self.data[off:off + hi - lo]):
                    self.rel[o] = (i & 0xffffffff, a)

    def section(self, va):
        return next((s[3] for s in self.secs if s[0] <= va < s[1]), None)

    def read(self, va, n):
        for lo, hi, off, _, ty in self.secs:
            if lo <= va and va + n <= hi:
                return bytes(n) if ty == 8 else self.data[off + va - lo:off + va - lo + n]
        raise ValueError(f"unmapped {va:#x}")


def check_owner(node, va, o):
    """The complete compiled function equals the complete #115 function outside its relocation fields."""
    body, want = bytearray.fromhex(o["raw"]), bytearray(node.read(va, o["size"]))
    require(len(body) == o["size"], "owner length")
    for off, kind, _, _ in o["rows"]:
        w = WIDTH[kind]
        body[off:off + w] = want[off:off + w] = bytes(w)
    require(body == want, f"owner {va:#x} differs outside relocation fields")


def place(node, owners, x, objects):
    """Return (bytes, RELATIVE rows) of object x at its #115 address, or raise."""
    va, raw = x["start"], bytes.fromhex(x["raw"])
    require(len(raw) == x["size"] > 0 and (va % x["align"] == 0 or x["basis"] != "whole input section"), "extent")
    if x["basis"] == "mergeable string entry":
        require(raw[-1:] == b"\0" and raw.count(b"\0") == 1, "string entry")
    refs = [u for u in x["users"] if str(u[0]) in owners]
    for user, off, kind, add, _, delta in refs:
        rows = [r for r in owners[str(user)]["rows"] if r[0] == off]
        require(len(rows) == 1 and rows[0][1] == kind and kind in (2, 9, 41, 42) and rows[0][2] == add, "reference field")
        # symbol address = field address + displacement - addend; delta = start of the object minus its symbol
        symbol = user + off + struct.unpack("<i", node.read(user + off, 4))[0] - add
        if kind != 2:                               # the field names a GOT slot, the slot names the symbol
            require(symbol in node.rel and node.rel[symbol][0] == 8, "GOT slot")
            symbol = node.rel[symbol][1]
        require(symbol + delta == va, f"reference {user:#x}+{off:#x}")
    if not refs:                                    # reached through a pointer slot of another object
        require(any(va <= s[2] < va + x["size"] for y in objects for s in y["links"]
                    if s[1] == "data" and node.rel.get(y["start"] + s[0]) == (8, s[2])), f"no reference to {va:#x}")
    out, relocs = bytearray(raw), []
    for off, value, add in x["cells"]:
        require(raw[off:off + 4] == bytes(4) and len(refs), "jump table cell")
        struct.pack_into("<i", out, off, refs[0][0] + value + add - (va + off))
    for off, kind, dest in x["links"]:
        require(raw[off:off + 8] == bytes(8) and node.rel.get(va + off) == (8, dest), f"pointer slot {va + off:#x}")
        relocs.append(dict(offset=off, width=8, kind=8, addend=dest))
    if 8 * len(relocs) == x["size"]:                # nothing but pointers: checked here, no window format for it
        want = {o for o in range(x["size"]) if va + o in node.rel_all}
        require({r["offset"] for r in relocs} == want and node.read(va, x["size"]) == bytes(out), f"pointer table {va:#x}")
        return bytes(out), relocs
    result = bp.compare_data(bytes(out), node.read(va, x["size"]), relocs, node.rel_all, va)
    require(result["raw_equal"], f"object {va:#x} differs")
    return bytes(out), relocs


def kind_of(x):
    if x["cells"]:
        return "jump table"
    if x["links"]:
        names = [s for s in x["links"]]
        if x["size"] == 24 and len(names) == 1 and names[0][1] == "data":
            return "panic Location"
        if x["section"] == ".data":
            return "lazy static"
        if x["size"] == 16 and len(names) == 1 and names[0][1] == "data":
            return "string reference"
        return "vtable" if any(s[1] != "data" for s in names) else "pointer table"
    return {"mergeable string entry": "string", "mergeable constant entry": "constant"}.get(x["basis"], "literal")


def label_of(x):
    k, raw = kind_of(x), bytes.fromhex(x["raw"])
    if k in ("string", "literal") and re.fullmatch(rb"[\x20-\x7e]{1,}\0?", raw):
        return f"{k} {raw.rstrip(bytes(1)).decode()[:60]!r}"
    if k == "vtable":
        first = next(s for s in x["links"] if s[1] != "data")
        return f"vtable with {(first[1] or hex(first[2]))[:90]}"
    return f"{k} at {x['start']:#x}"


def replay():
    doc = json.loads((HERE / "compiled.json").read_text())
    node = Node()
    node.rel_all = {o: r for o, r in node.rel.items()}
    owners, objects = doc["owners"], doc["objects"]
    for va, o in owners.items():
        check_owner(node, int(va), o)
    out = []
    for x in objects:
        body, relocs = place(node, owners, x, objects)
        out.append((x, body, relocs))
    return node, doc, out


def check_unwind(rows):
    """The compiled unwind record (program, CIE, personality, exception table) against the one of #115."""
    elf = unwind.load_target()
    for r in rows:
        frame = {k: bytes.fromhex(v) if k in ("cfa", "cie", "lsda") and isinstance(v, str) else v for k, v in r["compiled"].items()}
        if frame["types"] is not None:
            frame["types"] = tuple(frame["types"])
        why = unwind.cause(frame, elf.frame(r["start"]))
        require(why == r["result"] and why in ("equal", "padding"), f"unwind record of {r['start']:#x}: {why}")


def only_pointers(x):
    """A table of pointers alone has no comparable byte; byte_progress.compare_data refuses such a window."""
    return 8 * len(x["links"]) == x["size"]


def pointer_tables(out):
    return [dict(va=x["start"], size=x["size"], section=x["section"], build=x["build"], input_section=x["input"],
                 references=[[u[0], u[1], u[4]] for u in x["users"]], slots=x["links"]) for x, _, _ in out if only_pointers(x)]


def taken_windows():
    reg = bp.load_registry(ROOT, INDEX)
    rows = []
    for w in reg["data_windows"]:
        if w["target"] == "node115" and not w["id"].startswith("node115-staking-data-"):
            rows.append((w["address"], w["address"] + w["size"]))
    return sorted(rows)


def build(node, doc, out, keep):
    records, payload = [], bytearray()
    for x, body, relocs in out:
        if x["start"] not in keep or only_pointers(x):
            continue
        records.append(dict(va=x["start"], size=x["size"], section=x["section"], kind=kind_of(x), label=label_of(x), basis=x["basis"],
                            input_section=x["input"], build=x["build"], object=x["obj"], offset=len(payload), sha256=digest(body),
                            references=[[u[0], u[1], u[4]] for u in x["users"]], cells=len(x["cells"]), slots=x["links"], relocations=relocs))
        payload += body
    return records, bytes(payload)


def shard_rows(records, payload, evidence):
    rows = []
    for i, r in enumerate(records):
        own = next((v for k, v in OWNERS.items() if r["va"] <= int(k, 16) < r["va"] + r["size"]), {})
        row = dict(id=f"node115-staking-data-{r['va']:x}", component=own.get("component", "staking"), target="node115")
        if own.get("dependency"):
            row["dependency"] = own["dependency"]
        row.update(label=r["label"], section=r["section"], address=r["va"], size=r["size"], target_body_sha256=r["sha256"],
                   source=dict(path=PACKET + "/placed.bin", encoding="binary", offset=r["offset"], length=r["size"], body_sha256=r["sha256"]),
                   source_kind="rustc 1.95.0 compiled data, placed through the relocation of a matched function",
                   boundary_basis=f"Complete compiled object ({r['basis']})", evidence=evidence,
                   relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if r["relocations"] else None)
        rows.append(row)
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    for name in ("check", "write", "register"):
        g.add_argument("--" + name, action="store_true")
    args = p.parse_args()
    node, doc, out = replay()
    if args.check or args.register:
        keep = {r["va"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    else:
        rows = taken_windows()
        keep, last = set(), 0
        for x, _, _ in out:
            a, b = x["start"], x["start"] + x["size"]
            if a >= last and not any(lo < b and a < hi for lo, hi in rows):
                keep.add(a)
                last = b
    records, payload = build(node, doc, out, keep)
    text = json.dumps(dict(target_sha256=SHA256, records=records, pointer_tables=pointer_tables(out)), indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        (HERE / "placed.bin").write_bytes(payload)
    require((HERE / "records.json").read_text() == text and (HERE / "placed.bin").read_bytes() == payload, "stored records differ")
    shard = json.dumps(dict(schema_version=1, windows=[], data_windows=shard_rows(records, payload, PACKET + "/records.json")), indent=1, sort_keys=True) + "\n"
    if args.register:
        (ROOT / SHARD).write_text(shard)
        path = ROOT / INDEX
        index = json.loads(path.read_text())
        for f, b in ((PACKET + "/records.json", text.encode()), (PACKET + "/placed.bin", payload)):
            index["evidence_sha256"][f] = digest(b)
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    if args.check:
        require((ROOT / SHARD).read_text() == shard, "stored shard differs")
    kinds = {}
    for r in records:
        c = kinds.setdefault(r["kind"], [0, 0, 0])
        c[0] += 1; c[1] += r["size"]; c[2] += len(r["relocations"])
    print(f"target {SHA256}")
    frames = json.loads((HERE / "unwind.json").read_text())
    check_unwind(frames)
    print("unwind records: " + ", ".join(f"{r['start']:#x} {r['result']}" for r in frames))
    print(f"{len(doc['owners'])} matched functions, {sum(o['size'] for o in doc['owners'].values())} bytes, all equal outside relocation fields")
    print(f"{len(out)} compiled objects placed and equal, {len(records)} registered here, {len(payload)} bytes")
    tables = pointer_tables(out)
    print(f"{len(tables)} pointer tables checked against .rela.dyn, not registered (no comparable byte)")
    for k, c in sorted(kinds.items()):
        print(f"  {k}: {c[0]} objects, {c[1]} bytes, {c[2]} RELATIVE slots")


if __name__ == "__main__":
    main()
