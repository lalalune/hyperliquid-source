"""Static replay of the Exchange capture blocks and their whole-body rustc probes."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
A = HERE.parent / "RE-009-i3910-a-root-dispatch"
B = HERE.parent / "RE-009-i3910-b-root-dispatch"
KEYS = HERE.parent / "RE-009-node115-checkpoint-to-root-slots/records.json"
SHARD = ROOT / "research/byte-windows/abci-exchange-launch.json"
sys.path[:0] = [str(A), str(HERE.parent / "RE-009-node115-abci-checkpoint-execution")]
from verify import SHA, Target, compare, operands, require, sha
import map_root
import abci_hash_slots_115 as slots
import unwind_compare_115 as uw

LOW, HIGH = 0x2b7f5b0, 0x54423c0
LENGTHS = {LOW: 4668, HIGH: 4612}
SITES = {LOW: [(0x269a1b0, 0x269a7f4)],
         HIGH: [(0x4e34320, 0x4e34964), (0x4e34ce0, 0x4e35324)]}
# Operand offset, kind, native effective address, linked function, symbol fragment.
CALLS = {
    LOW: [(4541, 4, 0x5bbd780, 0x5bbd780, "9call_once"),
          (4563, 9, 0x64e4e70, 0x5bbc210, "15global_registry"),
          (4656, 4, 0x29f9300, 0x29f9300, "bridge_producer_consumer6helper")],
    HIGH: [(4600, 4, 0x57c3b30, 0x57c3b30, "CallbackB")],
}
ROLES = {0: ("drop_in_place", "note_drop"), 24: ("5visit", "note_visit"),
         32: ("6create", "note_create")}
SCOPE = (LOW, HIGH)


def encode(doc):
    return json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True).encode() + b"\n"


def inputs():
    paths = (HERE / "launch.rs", B / "Cargo.toml", B / "Cargo.lock",
             A / "records.json", B / "records.json", KEYS)
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}


def refs(t, start, code):
    return operands(t.disassemble(start, code), start, start + len(code))


def callers(t, start):
    result = []
    for parent, site in SITES[start]:
        body = t.body(parent)
        calls = [i.address for i, target in refs(t, parent, body).values()
                 if i.mnemonic == "call" and target == start]
        require(calls == [site], "caller")
        require(t.read(site - 13, 13).hex() == "488dbc2428010000488d742418",
                "capture array and slot vector")
        result.append(dict(start=hex(parent), site=hex(site), sha256=sha(body)))
    return result


def native_tables(t, start):
    """Use the prior independent 59-row binding, then check live accesses and addends."""
    old = json.loads(((A if start == LOW else B) / "records.json").read_bytes())
    require(old["target_sha256"] == SHA, "prior snapshot")
    if start == LOW:
        rows = [(r["slot"], r["table"], r["size"], r["alignment"], r["drop"],
                 r["visitor"], r["constructor"]) for r in old["rows"]]
        projected = map_root.decode(t.body(start))
    else:
        rows = [(r["slot"], int(r["vtable"], 16), r["size"], r["align"],
                 int(r["drop"] or "0", 16), int(r["visit"], 16), int(r["create"], 16))
                for r in old["target_descriptors"]]
        projected = [int(row["vtable"], 16) for row in slots.bind(t.data)["slots"]]
    names = ["locus"] + [r["key"] for r in json.loads(KEYS.read_bytes()) if r["scope"] == "exchange"]
    require(len(names) == len(projected) == len(rows) == 59, "ordinal count")
    tables = {}
    for i, (ordinal, dest, size, align, drop, visit, create) in enumerate(rows):
        require(ordinal == i and dest == projected[i], "capture ordinal")
        require(t.section(dest)["name"] == ".data.rel.ro" and
                t.read(dest, 40) == struct.pack("<5Q", 0, size, align, 0, 0), "header")
        expected = {24: visit, 32: create}
        if drop:
            expected[0] = drop
        actual = {k: t.relative[dest+k] for k in range(40) if dest+k in t.relative}
        require(expected == actual, "native method roles")
        if dest not in tables:
            methods = [dict(slot=k, destination=hex(va), sha256=sha(t.body(va)))
                       for k, va in sorted(actual.items())]
            tables[dest] = dict(tag=len(tables) + 1, destination=hex(dest), size=size,
                                align=align, methods=methods, ordinals=[], labels=[])
        tables[dest]["ordinals"].append(i)
        tables[dest]["labels"].append(names[i])
    require(len(tables) == 45 and rows[17][1] != rows[24][1] == rows[55][1]
            and rows[17][2:] == rows[24][2:], "same-role table distinction")
    return list(tables.values())


def edges(t, start, tables):
    body = t.body(start)
    links = refs(t, start, body)
    pc = [(k, dest) for k, (i, dest) in links.items() if i.mnemonic == "lea"]
    require([dest for _, dest in pc] == [int(r["destination"], 16) for r in tables],
            "first-use descriptor order")
    expected = [(k, 2, dest) for k, dest in pc]
    for k, kind, dest, fn, _ in CALLS[start]:
        require(links[k][0].mnemonic == "call" and links[k][1] == dest, "scheduler edge")
        require((t.relative[dest] if kind == 9 else dest) == fn, "scheduler GOT")
        expected.append((k, kind, dest))
    require(list(links) == [k for k, _, _ in expected], "complete operand set")
    return expected


def validate_bindings(tables, methods):
    require(len(tables) == len(methods) == 45, "descriptor binding count")
    for t, row in zip(tables, methods, strict=True):
        require([m["slot"] for m in t["methods"]] == [m["slot"] for m in row],
                "vtable method offsets")
        for method in row:
            slot = method["slot"]
            role, observer = ROLES[slot]
            require(role in method["symbol"] and observer in method["hook"]
                    and method["tag"] == t["tag"], "method role and tag")


def comparison(t, start, code, relocs, bindings):
    native = t.body(start)
    require(len(code) == len(native) == LENGTHS[start], "whole FDE")
    placed = bytearray(code)
    for (k, kind, dest), row in zip(bindings, relocs, strict=True):
        require(row == dict(offset=k, kind=kind, width=4, addend=-4), "unexpected RELA")
        require(code[k:k+4] == bytes(4), "relocatable operand")
        struct.pack_into("<i", placed, k, dest + row["addend"] - (start+k))
    require(placed == native, "destination or code mismatch")
    result = compare(code, native, relocs)
    require(result["relocation_qualified"], "relocation qualification")
    return result


def shard(records):
    d = str(HERE.relative_to(ROOT))
    evidence = d + "/records.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(
            id=f"node115-abci-exchange-launch-{va:x}", component="abci", target="node115",
            start=va, end=r["end"], target_body_sha256=r["target_body_sha256"],
            label=f"ABCI Exchange root launcher over 59 singleton inputs ({va:#x})",
            source_kind="Rust 1.95.0 with Rayon 1.10.0, unplaced ET_REL STT_FUNC",
            boundary_basis="Complete #115 indexed FDE, compiler and linked STT_FUNC/FDE, equal CIE and CFI",
            source=dict(path=d + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"]-va, body_sha256=r["source_body_sha256"]),
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows)


def replay(t, doc, raw):
    require(doc["target_sha256"] == sha(t.data) == SHA and doc["inputs"] == inputs(), "inputs")
    image = uw.Image(t.data)
    offset = 0
    for start, r in zip(SCOPE, doc["records"], strict=True):
        native = t.body(start)
        require((r["start"], r["end"], r["source_offset"]) ==
                (start, start + len(native), offset), "extent")
        code = raw[offset:offset+len(native)]
        require(r["source_body_sha256"] == sha(code) and r["target_body_sha256"] == sha(native),
                "body hashes")
        tables = native_tables(t, start)
        require(r["tables"] == tables and r["callers"] == callers(t, start), "native inputs")
        validate_bindings(tables, r["source_methods"])
        for (k, kind, dest, fn, role), link in zip(CALLS[start], r["calls"], strict=True):
            require(role in link["symbol"] and link["offset"] == k and link["operand"] == hex(dest)
                    and link["function"] == hex(fn) and link["sha256"] == sha(t.body(fn)),
                    "external function")
        fields = edges(t, start, tables)
        cmp = comparison(t, start, code, r["relocations"], fields)
        require(cmp == r["comparison"], "metrics")
        frame = json.loads(encode(image.frame(start)))
        require(frame == r["target_unwind"] and not uw.differences(r["object_unwind"], frame)
                and not uw.differences(r["linked_unwind"], frame), "unwind")
        print(hex(start), len(native), "raw", cmp["raw_equal_bytes"], "outside", cmp["non_relocation_bytes"],
              "fields", len(fields), "tables", len(tables), "placed", len(native), "unwind equal")
        offset += len(native)
    require(offset == len(raw), "trailing bytes")
    require(shard(doc["records"]) == json.loads(SHARD.read_bytes()), "shard")


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--deps", type=Path)
    options = parser.parse_args()
    target = Target()
    print("node #115", SHA)
    if options.rebuild or options.write:
        from compiler import rebuild
        rebuild(target, options)
    replay(target, json.loads((HERE / "records.json").read_bytes()), (HERE / "bodies.bin").read_bytes())
