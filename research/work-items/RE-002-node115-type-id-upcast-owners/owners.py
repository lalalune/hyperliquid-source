#!/usr/bin/env python3
"""Name the owners of 232 small node 115 functions from vtable slots, returned vtables and TypeId constants.

build   write records.json from the shard as it stood before the correction
apply   write the corrected label and dependency into the shard
verify  derive everything again and compare with records.json and the shard
"""
import collections, hashlib, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/foundation-alt-serde-json-seq-tuples-w2.json"
RELA, RELA_SIZE = 0x6be8, 0x163cc8
TEXT = range(0x1419300, 0x63f0a00)
RELRO = range(0x63f3c20, 0x64df248)
TYPE_ID = (bytes.fromhex("4889f80f1005"), bytes.fromhex("0f1107c3"))
TYPES = HERE.parent / "RE-002-i11389-anyhow-errorvtable-types"
UPCAST = (bytes.fromhex("4889f8488d15"), b"\xc3")
OBJECT_REF = (bytes.fromhex("488d4738488d15"), b"\xc3")


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(self.data).hexdigest() == TARGET
        self.rel, self.slots = {}, collections.defaultdict(list)
        for off, info, addend in struct.iter_unpack("<QQq", self.data[RELA:RELA + RELA_SIZE]):
            if info & 0xffffffff == 8:
                self.rel[off] = addend
                self.slots[addend].append(off)

    def code(self, va, n):
        return self.data[va - 0x1000:va - 0x1000 + n]

    def word(self, va):
        return struct.unpack_from("<Q", self.data, va - 0x2000)[0]

    def field(self, va, shape):
        """Address named by the one RIP-relative operand of an exactly shaped body, or None."""
        head, tail = shape
        body = self.code(va, len(head) + 4 + len(tail))
        if not (body.startswith(head) and body.endswith(tail)):
            return None
        return va + len(head) + 4 + struct.unpack_from("<i", body, len(head))[0]

    def vtable(self, slot):
        """Head of the vtable holding a method slot: size and align are the first unrelocated words before it."""
        p = slot - 8
        while p in self.rel:
            p -= 8
        assert self.word(p) in (1, 2, 4, 8, 16)
        return p - 16, (slot - p - 8) // 8, self.word(p - 8), self.word(p)

    def method(self, table, index):
        return self.rel.get(table + 24 + 8 * index)


def known_types():
    rows = [line.split("\t") for line in (HERE / "std-type-ids.tsv").read_text().splitlines()]
    return {r[0]: (r[3], int(r[1]), int(r[2])) for r in rows}


def classify(node, start, known):
    const = node.field(start, TYPE_ID)
    if const is not None:
        ident = node.data[const:const + 16].hex()
        places = sorted({node.vtable(s)[1:] for s in node.slots[start]})
        assert len(places) == 1
        (slot, size, align), = places
        name = None
        if ident in known:
            name, a, b = known[ident]
            assert (a, b) == (size, align)
        table = node.vtable(node.slots[start][0])[0]
        what = name or "type unresolved, TypeId " + ident
        if slot == 4:
            assert node.method(table, 2) in RELRO and all(node.method(table, i) in TEXT for i in (0, 1, 3, 5, 6, 7))
            row = ("error-type-id", "core::error::Error::type_id for " + what, "rust-core")
        elif slot == 0:
            row = ("any-type-id", "core::any::Any::type_id for " + what, "rust-core")
        elif slot == 2 and size == 24:
            row = ("callsite-type-id", "tracing_core::Callsite::private_type_id in a DefaultCallsite vtable", "vendored-crates")
        elif slot == 7:
            row = ("hyper-io-type-id", "hyper upgrade Io::__hyper_type_id for " + what, "vendored-crates")
        else:
            raise ValueError("unexpected slot")
        return dict(kind=row[0], type_id=ident, vtable=table, slot=slot, size=size, align=align), row[1], row[2]
    table = node.field(start, UPCAST)
    assert table in RELRO
    place, = node.slots[start]
    before = node.rel.get(place - 8)
    inner_table = node.field(before, OBJECT_REF) if before in TEXT else None
    if inner_table is not None:
        assert inner_table in RELRO and node.vtable(node.slots[node.method(table, 4)][0])[1] == 4
        inner, align, outer = node.word(inner_table + 8), node.word(inner_table + 16), node.word(table + 8)
        assert align <= 8 and outer == 0x38 + (inner + 7) // 8 * 8 and node.word(table + 16) == 8
        return (dict(kind="anyhow-object-boxed", returned_vtable=table, record_slot=place, object_ref=before,
                     error_vtable=inner_table, error_size=inner, error_align=align, size=outer),
                "anyhow::error::object_boxed, ErrorImpl vtable " + hex(table), "vendored-crates")
    holder, slot, size, align = node.vtable(place)
    inner, own = node.method(table, 0), node.method(holder, 0)
    ids = {node.data[c:c + 16].hex() for c in (node.field(inner, TYPE_ID), node.field(own, TYPE_ID))}
    ident, = ids
    name, a, b = known[ident]
    assert (a, b) == (size, align) == (node.word(table + 8), node.word(table + 16))
    method = {2: "as_any", 3: "as_any_mut", 4: "into_any"}[slot]
    return (dict(kind="http-any-clone", type_id=ident, returned_vtable=table, vtable=holder, slot=slot, size=size, align=align),
            "http::extensions::AnyClone::" + method + " for " + name, "vendored-crates")


def shard():
    raw = SHARD.read_text()
    top = json.loads(raw)
    assert json.dumps(top, separators=(",", ":")) + "\n" == raw
    return top


def wrong(label):
    return "3Any7type_id" in label or "16StaticStrPayload" in label


def build():
    node, known, out = Node(), known_types(), []
    for w in shard()["windows"]:
        if w["dependency"] == "rust-std" and wrong(w["label"]):
            proof, label, dependency = classify(node, w["start"], known)
            out.append(dict(id=w["id"], start=w["start"], end=w["end"], old_label=w["label"], old_dependency="rust-std",
                            label=label + " (" + hex(w["start"]) + ")", dependency=dependency, proof=proof))
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, records=out), indent=1) + "\n")


def current_label(record):
    """RE-002-i11389-anyhow-errorvtable-types later named E for three object_boxed rows, from the same tables."""
    named = [t for t in json.loads((TYPES / "types.json").read_text())
             if "E" in t and t["slot_windows"]["object_boxed"] == record["id"]]
    if not named:
        return record["label"]
    (table,), proof = named, record["proof"]
    assert proof["kind"] == "anyhow-object-boxed"
    assert [int(x, 16) for x in (table["error_vtable"], table["dyn_error_vtable"], table["slots"]["object_ref"],
                                 table["slots"]["object_boxed"])] == [
        proof["record_slot"] - 16, proof["error_vtable"], proof["object_ref"], record["start"]]
    spec = importlib.util.spec_from_file_location("anyhow_errorvtable_relabel", TYPES / "relabel.py")
    packet = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packet)
    return packet.wanted()[record["id"]]


def apply():
    rows = {r["id"]: r for r in json.loads((HERE / "records.json").read_text())["records"]}
    top = shard()
    for w in top["windows"]:
        if w["id"] in rows:
            w["label"], w["dependency"] = current_label(rows[w["id"]]), rows[w["id"]]["dependency"]
    SHARD.write_text(json.dumps(top, separators=(",", ":")) + "\n")


def verify():
    node, known = Node(), known_types()
    rows = json.loads((HERE / "records.json").read_text())["records"]
    windows = {w["id"]: w for w in shard()["windows"]}
    assert not any(w["dependency"] == "rust-std" and wrong(w["label"]) for w in windows.values())
    count = collections.Counter()
    for r in rows:
        proof, label, dependency = classify(node, r["start"], known)
        assert proof == r["proof"] and label + " (" + hex(r["start"]) + ")" == r["label"] and dependency == r["dependency"]
        w = windows[r["id"]]
        assert (w["start"], w["end"], w["label"], w["dependency"]) == (r["start"], r["end"], current_label(r), dependency)
        count[proof["kind"], dependency, r["end"] - r["start"]] += 1
    for key, n in sorted(count.items()):
        print(n, *key)
    string = next(k for k, v in known.items() if v[0] == "String")
    holders = [a for a in sorted(node.slots) if a in TEXT and node.field(a, TYPE_ID) is not None]
    same = [a for a in holders if node.data[node.field(a, TYPE_ID):][:16].hex() == string]
    print("functions of this shape referenced from relocated data:", len(holders))
    print("functions returning TypeId::of::<String>():", *map(hex, same))
    assert not {r["start"] for r in rows} & set(same)
    named = sorted({r["label"].split(" for ")[1].split(" (")[0] for r in rows if " for " in r["label"] and "unresolved" not in r["label"]})
    print("types named by the std probe:", ", ".join(named))
    print("distinct unresolved TypeIds:", len({r["proof"]["type_id"] for r in rows if "unresolved" in r["label"]}))
    print(len(rows), "corrected labels,", sum(r["end"] - r["start"] for r in rows), "bytes")


if __name__ == "__main__":
    dict(build=build, apply=apply, verify=verify)[sys.argv[1]]()
