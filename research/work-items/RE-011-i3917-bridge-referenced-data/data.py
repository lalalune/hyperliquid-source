#!/usr/bin/env python3
"""Place compiled data sections in node #115 through the relocations of the functions that use them.

data.py --check       re-derive every number from facts.json and #115, compare with data.bin and windows.json, run the controls
data.py --write       the same, then write data.bin and windows.json
data.py --register    write the data-window shard and pin the evidence (run under the checkout lock)

facts.json holds compiler output only: function bodies, their relocation fields and the data sections they name.
The node is read as data and never run.
"""
import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/elf_index.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/bridge-3917-referenced-data.json"
PREFIX = "node115-bridge-refdata-"
WIDTH = {1: 8, 24: 8}
# Objects that library code brings: panic texts, the std Once closure vtable, the indexmap Location.
DEPENDENCY = {0x467008: "rust-core", 0x46787B: "rust-core", 0x93E331: "rust-core", 0x7BC540: "rust-alloc",
              0x63FDB60: "rust-std", 0x649E930: "vendored-crates"}
# The lazily read build mode: its initializer 0x1568de0 is registered to foundation (base/src/build_mode.rs).
OWNER = {0x64F01C0: "foundation"}


def label(body, obj, users):
    tail = " used by " + ", ".join(users[:3]) + (" and %d more" % (len(users) - 3) if len(users) > 3 else "")
    if any(r["kind"] == 2 for r in obj["relocations"]):
        return "%d-cell jump table of %s" % (len(obj["relocations"]), users[0])
    if obj["section"].startswith(".data.rel.ro"):
        return "vtable or Location record" + tail
    if obj["section"].startswith(".data."):
        return "static " + obj["section"].split("17hE")[0].rsplit("..", 1)[-1][6:] + tail
    if obj["section"].startswith(".rodata.cst"):
        return "%d-byte constant" % len(body) + tail
    return "literal " + ascii(body.decode("latin1"))[:60] + tail


def require(ok, what):
    if not ok:
        raise ValueError(what)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(sha(self.raw) == SHA, "node #115 digest")
        self.secs = [s for s in sections(self.raw) if s["address"]]
        self.relative = {}
        for s in self.secs:
            if s["name"] == ".rela.dyn":
                for at, info, add in struct.iter_unpack("<QQq", self.raw[s["offset"]:s["offset"] + s["size"]]):
                    if info & 0xFFFFFFFF == 8:
                        self.relative[at] = add

    def section(self, va):
        return next(s for s in self.secs if s["address"] <= va < s["address"] + s["size"])

    def read(self, va, n):
        s = self.section(va)
        require(va + n <= s["address"] + s["size"] and s["name"] != ".bss", "outside " + s["name"])
        at = s["offset"] + va - s["address"]
        return self.raw[at:at + n]


def masked(body, fields):
    body = bytearray(body)
    for at, width in fields:
        body[at:at + width] = bytes(width)
    return bytes(body)


def functions(node, facts):
    """Every user body equals its #115 function outside its relocation fields."""
    raw = 0
    for start, f in facts["bodies"].items():
        body, fields = bytes.fromhex(f["body"]), [(at, WIDTH.get(k, 4)) for at, k in f["fields"]]
        target = node.read(int(start, 16), f["size"])
        require(len(body) == f["size"] and masked(body, fields) == masked(target, fields), "body of 0x" + start)
        raw += len(body)
    return raw


def place(node, facts, obj):
    """Address and linked bytes of one compiled object, from every reference of the matched bodies to it."""
    places = set()
    for use in obj["uses"]:
        at = int(use["function"], 16) + use["offset"]
        require([use["offset"], use["kind"]] in facts["bodies"][use["function"]]["fields"] and use["kind"] == 2, "operand")
        disp, = struct.unpack("<i", node.read(at, 4))
        places.add(at + disp - use["addend"] - use["entry"])
    require(len(places) == 1, "uses disagree")
    va, = places
    body, slots, basis = bytearray.fromhex(obj["bytes"]), [], []
    for r in obj["relocations"]:
        at = r["offset"]
        if r["kind"] == 2:              # jump-table cell: label of the using function minus the table address
            require(obj["section"].startswith(".rodata") and r["text"] and body[at:at + 4] == bytes(4), "cell")
            owner = {u["function"] for u in obj["uses"]}
            require(len(owner) == 1, "one table, one function")
            label = r["value"] + r["addend"] - at
            require(0 <= label < facts["bodies"][min(owner)]["size"], "label outside the function")
            body[at:at + 4] = struct.pack("<i", int(min(owner), 16) + label - va)
            continue
        require(r["kind"] == 1 and body[at:at + 8] == bytes(8) and va + at in node.relative, "pointer slot")
        dest = node.relative[va + at]
        want = bytes.fromhex(r["body"])
        same = masked(want, r["fields"]) == masked(node.read(dest, len(want)), r["fields"])
        slots.append(dict(offset=at, width=8, kind=8, addend=dest))
        basis.append(dict(slot=hex(va + at), destination=hex(dest), compiled_section=r["section"], bytes=len(want),
                          equal=same))
    return va, bytes(body), slots, basis


def controls(node, rows, blob):
    """Any changed byte, any one-byte shift and any changed slot is rejected."""
    flips = shifts = slots = 0
    for w in rows:
        va, body = int(w["address"], 16), blob[w["offset"]:w["offset"] + w["size"]]
        target = node.read(va, len(body))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            require(bytes(bad) != target, "bit flip accepted")
            flips += 1
        for step in (-1, 1):
            moved = node.read(va + step, len(body)) != body
            shifts += moved
            require(moved or len(set(body)) == 1, "shift accepted at " + w["address"])
        for r in w["relocations"]:
            require(node.relative[va + r["offset"]] == r["addend"], "slot")
            slots += 1
    return dict(bit_flips=flips, rejected_shifts=shifts, slots=slots)


def derive():
    node = Node()
    facts = json.loads((HERE / "facts.json").read_text())
    total = functions(node, facts)
    blob, rows = b"", []
    for obj in facts["objects"]:
        va, body, slots, basis = place(node, facts, obj)
        require(hex(va) == obj["address"], "address of " + obj["address"])
        require(node.read(va, len(body)) == body, "bytes at " + hex(va))
        require(va % obj["align"] == 0, "alignment")
        users = sorted({"0x" + u["function"] for u in obj["uses"]})
        rows.append(dict(address=hex(va), size=len(body), section=node.section(va)["name"], offset=len(blob), sha256=sha(body),
                         compiled_section=obj["section"], harness=obj["harness"],
                         unit="merge entry" if obj["flags"] & 0x10 else "whole input section",
                         users=users, uses=len(obj["uses"]),
                         cells=sum(r["kind"] == 2 for r in obj["relocations"]),
                         component=OWNER.get(va, "bridge"), dependency=DEPENDENCY.get(va), label=label(body, obj, users), relocations=slots, pointers=basis))
        blob += body
    rows.sort(key=lambda w: int(w["address"], 16))
    for a, b in zip(rows, rows[1:]):
        require(int(a["address"], 16) + a["size"] <= int(b["address"], 16), "overlap at " + b["address"])
    starts = [int(w["address"], 16) for w in rows]
    wanted, missing = json.loads((HERE / "destinations.json").read_text()), []
    for section, va, users in wanted:
        i = bisect.bisect_right(starts, int(va, 16)) - 1
        if i < 0 or int(va, 16) >= starts[i] + rows[i]["size"]:
            missing.append(va)
    summary = dict(functions=len(facts["bodies"]), function_bytes=total, windows=len(rows), bytes=len(blob),
                   jump_table_cells=sum(w["cells"] for w in rows), pointer_slots=sum(len(w["relocations"]) for w in rows),
                   destinations=len(wanted), destinations_covered=len(wanted) - len(missing), not_covered=missing,
                   controls=controls(node, rows, blob))
    return blob, dict(target_sha256=SHA, summary=summary, windows=rows)


def text(doc):
    return json.dumps(doc, indent=1) + "\n"


def others():
    """Extents of the node #115 data windows of every other shard."""
    index = json.loads((ROOT / "research/data-windows.json").read_text())
    rows = list(index["data_windows"])
    for shard in index["shards"]:
        if shard != SHARD:
            rows += json.loads((ROOT / shard).read_text()).get("data_windows", [])
    return sorted((w["address"], w["address"] + w["size"]) for w in rows if w["target"] == "node115")


def register(blob, doc):
    rows, taken = [], others()
    for i, w in enumerate(doc["windows"]):
        va = int(w["address"], 16)
        clash = [t for t in taken if t[0] < va + w["size"] and va < t[1]]
        if clash:
            require(clash == [(va, va + w["size"])], "another extent at " + w["address"])
            continue                    # the same extent is already registered from another build
        row = dict(id=PREFIX + "%x" % va, target="node115", component=w["component"])
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(label=w["label"], section=w["section"],
                   address=va, size=w["size"], target_body_sha256=w["sha256"],
                   source=dict(path=REL + "/data.bin", encoding="binary", offset=w["offset"], length=w["size"],
                               body_sha256=sha(blob[w["offset"]:w["offset"] + w["size"]])),
                   source_kind="rustc 1.95.0 data section of the %s harness (recipe in build.sh)" % w["harness"],
                   boundary_basis="Compiled %s placed by the PC32 references of the matched functions" % w["unit"],
                   evidence=REL + "/windows.json",
                   relocations=dict(path=REL + "/windows.json", pointer=["windows", i, "relocations"])
                   if w["relocations"] else None)
        rows.append(row)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1) + "\n")
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    for name in ("data.bin", "windows.json"):
        reg["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    path.write_text(json.dumps(reg, indent=2) + "\n")
    print("registered", len(rows), "data windows,", sum(r["size"] for r in rows), "bytes;", len(doc["windows"]) - len(rows),
          "extents already registered")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    blob, doc = derive()
    if args.write:
        (HERE / "data.bin").write_bytes(blob)
        (HERE / "windows.json").write_text(text(doc))
    require((HERE / "data.bin").read_bytes() == blob and (HERE / "windows.json").read_text() == text(doc), "stale output")
    if args.register:
        register(blob, doc)
        return
    for w in doc["windows"]:
        print(w["address"], w["size"], w["section"], w["unit"], w["harness"], "cells=%d" % w["cells"],
              "slots=%d" % len(w["relocations"]), "users=" + ",".join(w["users"]))
        for p in w["pointers"]:
            print("  slot", p["slot"], "->", p["destination"], p["compiled_section"], p["bytes"],
                  "bytes equal" if p["equal"] else "compiled body differs")
    print(json.dumps(doc["summary"]))
    print("PASS")


if __name__ == "__main__":
    main()
