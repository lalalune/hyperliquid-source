#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 comparison of the compact MultiSig writer. No image is loaded as code."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-001-node115-p06-multisig-hash-bytes"
sys.path[:0] = [str(ROOT / "tools"), str(OLD / "tools")]
import unwind_compare_115 as unwind
from byte_progress import compare
from relobj import demangle

PIN = "8707c1e5ddce4c6bedd22ad23cd6d958c9df8bab"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR_SHA = "ceaa8ac401884e24d475aa32fabdae43b046b50bda1ec4040185ff0adbc3f3ca"
OLD_RECORDS = "4ae5e87bd11889ec4f28606bf832cc2365af386d1a334c6ee893fc18158ebbbe"
START, END = 0x3D37E80, 0x3D3852D
ID = "node115-p06-multisig-hash-bytes-3d37e80"
SYMBOL = "node115_multi_array::multi_sig_hash_bytes"
ARCHIVE = "libnode115_multi_array.a"
NESTED = 0x36C5720


def need(ok, what):
    if not ok:
        raise ValueError(what)


def digest(blob):
    return sha256(blob).hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, default=bytes.hex) + "\n").encode()


def before():
    raw = (HERE / "prior.json").read_bytes()
    need(digest(raw) == PRIOR_SHA, "pin5 prior row")
    old, = json.loads(raw)["windows"]
    need((old["id"], old["start"], old["end"]) == (ID, START, END), "prior identity")
    records = (OLD / "records.json").read_bytes()
    need(digest(records) == OLD_RECORDS, "negative records")
    rec, = json.loads(records)["records"]
    body = (OLD / "bodies.bin").read_bytes()
    need(digest(body) == old["source"]["body_sha256"] == rec["source_body_sha256"], "negative body")
    return old, rec, body


def window(body, old):
    prefix = HERE.relative_to(ROOT).as_posix()
    return dict(
        id=ID, start=START, end=END, component="action-wire", target="node115",
        target_body_sha256=old["target_body_sha256"],
        label="MultiSig compact five-field MessagePack writer with 0x02 prefix (0x3d37e80)",
        source=dict(path=prefix + "/writer.bin", encoding="binary", offset=0,
                    length=len(body), body_sha256=digest(body)),
        source_kind="Rust 1.95.0 ThinLTO with three codegen units, unplaced ET_REL function",
        boundary_basis="Complete .text FDE, compiler STT_FUNC, call-frame program and LSDA",
        evidence=prefix + "/comparison.json",
        relocations=dict(path=prefix + "/comparison.json", pointer=["records", 0, "relocations"]),
        prior_candidate=old,
    )


def extract(raw):
    obj = unwind.Object(raw)
    hits = [(n, s, off, size) for names, s, off, size in obj.functions()
            for n in names if demangle(n) == SYMBOL]
    need(len(hits) == 1, "expected one compiler function")
    name, sec, at, size = hits[0]
    need(size == END - START, "compiler extent")
    body, spans = obj.body(sec, at, size)
    relocs, symbols = [], []
    for pos, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        if not at <= pos < at + size:
            continue
        off = pos - at
        need(kind in (2, 4, 9) and addend == -4 and body[off:off + 4] == bytes(4), "unplaced field")
        relocs.append(dict(offset=off, width=4, kind=kind, addend=addend))
        symbol = dict(offset=off, symbol_index=idx, symbol=obj.symbol(idx))
        if kind == 2:
            _, _, section, value, count = obj.syms[idx]
            need(obj.section_name(section).startswith(".rodata"), "literal section")
            literal = obj.section(section)[value:]
            symbol["literal"] = literal[:count or len(literal)].decode("ascii")
        symbols.append(symbol)
    need(len(relocs) == 38 and tuple((r["offset"], 4) for r in relocs) == spans, "field spans")
    return name, body, relocs, symbols, obj.frame(sec, at)


def bindings(node, archive):
    """Resolve the actual archive references on both fresh builds, including local mismatches."""
    from relobj import members
    from relnode import Linker
    objs = [o for o in members(archive) if o.name.split(":")[-1].startswith("node115_multi_array-")]
    hits = [(o, b, fs) for o in objs for _, n, b, fs in o.funcs() if demangle(n) == SYMBOL]
    need(len(hits) == 1, "archive writer")
    obj, body, fields = hits[0]
    linker = Linker(node, objs)
    rows, why = linker.fields(body, fields, START)
    need(rows is not None, why)
    result = []
    for field, idx, dest, slot in rows:
        outcome, detail = linker.resolve(obj, idx, dest, slot, addend=field["addend"])
        real = node.ptr[dest] if slot else dest
        if real == NESTED:
            need(outcome == "differs" and "n115_36c5720" in detail, "nested double")
            outcome = "stand-in"
        elif real in (0x41C6110, 0x419F340):
            need(outcome == "differs", "local helper control")
            outcome = "registered"
        result.append(dict(offset=field["offset"], field_target=dest, destination=real,
                           outcome=outcome, detail=detail))
    need(Counter(r["outcome"] for r in result) == {"equal": 30, "registered": 7, "stand-in": 1},
         "unaccounted archive destination")
    return obj.d, result


def check_calls(image, target, fields, symbols, resolution, old):
    need(len(fields) == len(resolution) == len(old) == len(symbols), "incomplete call/data log")
    for f, sym, row, prev in zip(fields, symbols, resolution, old):
        off = f["offset"]
        field = START + off - f["addend"] + struct.unpack_from("<i", target, off)[0]
        dest = int(image.slots[field], 16) if f["kind"] == 9 else field
        for item in (row, prev):
            need((item["offset"], item["field_target"], item["destination"]) == (off, field, dest),
                 f"wrong destination at {off:#x}")
        need(row["outcome"] == prev["outcome"] and sym["offset"] == off, "referent classification")
        if f["kind"] == 2:
            literal = sym["literal"].encode("ascii")
            pos = image._offset(".rodata", dest)
            need(literal and image.data[pos:pos + len(literal)] == literal
                 and row["detail"] == f"data {literal!r}", "literal mismatch")
        if row["outcome"] == "equal":
            expected = prev["detail"].replace("node115_p06_multisig_hash_bytes", "node115_multi_array")
            need(row["detail"] == expected, "changed helper or data referent")
        if row["outcome"] == "registered":
            kind = "write_str" if dest == 0x41C6110 else "serialize_newtype_struct"
            need(kind in demangle(sym["symbol"]) and prev["destination_window"], "helper identity")
            need("length " in row["detail"] and row["detail"].split("length ")[1]
                 in prev["detail"], "lost helper mismatch")
        if row["outcome"] == "stand-in":
            need(dest == NESTED and "n115_36c5720" in sym["symbol"]
                 and row["detail"].endswith("length 851 vs 129"), "stand-in status")
    # The reverse call passes through a RELATIVE slot within the nested dispatcher's FDE.
    ip = 0x36C5944
    call = image.body(ip, 6)
    slot = ip + 6 + struct.unpack_from("<i", call, 2)[0]
    need(call[:2] == b"\xff\x15" and slot == 0x64E8F88 and image.slots[slot] == hex(START),
         "inbound slot")
    need(NESTED <= ip < image.fdes[NESTED]["end"], "inbound caller")
    return dict(caller=NESTED, site=ip, slot=slot, destination=START)


def report(image, raw, resolution):
    old, previous, prior_body = before()
    need(image.fdes[START]["end"] == END, "target FDE")
    target = image.body(START, END - START)
    need(digest(target) == old["target_body_sha256"], "target writer")
    name, body, fields, symbols, compiled = extract(raw)
    need(fields == previous["relocations"], "original and fresh compiler field sets")
    current = compare(body, target, fields)
    former = compare(prior_body, target, previous["relocations"])
    need(current["relocation_qualified"] and current["equal_non_relocation_bytes"] == 1557,
         "fixed-byte mismatch")
    bad = former["non_relocation_difference_offsets"]
    need(bad == previous["differing_offsets_outside_relocations"]
         and len(bad) == 102 and (min(bad), max(bad)) == (0x183, 0x1f0), "prior negative")
    need([i for i, (a, b) in enumerate(zip(body, prior_body)) if a != b] == bad, "store-only change")
    frame = image.frame(START)
    need(not unwind.differences(compiled, frame) and compiled["sites"] == frame["sites"]
         and len(frame["sites"]) == 6, "CIE, CFI, personality or LSDA")
    inbound = check_calls(image, target, fields, symbols, resolution, previous["resolution"])
    row = dict(
        id=ID, start=START, end=END, target_body_sha256=digest(target),
        source_body_sha256=digest(body), object_sha256=digest(raw), symbol=name,
        probe_symbol=SYMBOL, source_offset=0, comparison=current, relocations=fields,
        object_symbols=symbols, resolution=resolution, inbound=inbound,
        unwind=dict(compiler=compiled, target=frame, differences=[]),
    )
    doc = dict(target_sha256=SHA, base_commit=PIN, captured_binary_executed=False,
               prior=dict(registry_sha256=PRIOR_SHA, records_sha256=OLD_RECORDS,
                          source_body_sha256=digest(prior_body), comparison=former),
               records=[row])
    return body, doc, dict(schema_version=1, windows=[window(body, old)])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--builds", type=Path, help="build.sh output directory containing a and b")
    p.add_argument("--write", action="store_true", help="refresh the local packet after two builds")
    p.add_argument("--candidate", type=Path, help="emit a proposal in work/ only")
    args = p.parse_args()
    need(not args.write or args.builds, "--write needs two real builds")
    if args.builds:
        from relnode import Node
        node = Node()
        need(digest(node.d) == SHA, "wrong node #115")
        pair = []
        for part in ("a", "b"):
            a = args.builds / part / "release" / ARCHIVE
            raw, outcome = bindings(node, a)
            print(f"build {part}  object {digest(raw)}  body {digest(extract(raw)[1])}")
            pair.append((raw, outcome))
        need(pair[0] == pair[1], "object or referents differ between builds")
        raw, outcome = pair[0]
        del node
    else:
        raw = (HERE / "writer.o").read_bytes()
        outcome = json.loads((HERE / "comparison.json").read_bytes())["records"][0]["resolution"]
    need(unwind.SHA256 == SHA, "target pin")
    image = unwind.load_target()
    body, doc, candidate = report(image, raw, outcome)
    for name, data in (("writer.bin", body), ("writer.o", raw), ("comparison.json", encode(doc))):
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            need((HERE / name).read_bytes() == data, f"stale {name}")
    if args.candidate:
        need(args.candidate.resolve().parent == ROOT / "work", "only a scratch proposal is allowed")
        args.candidate.write_text(json.dumps(candidate, separators=(",", ":")) + "\n")
        print("proposal sha256", digest(args.candidate.read_bytes()))
    rec, = doc["records"]
    for tag, result in (("prior", doc["prior"]["comparison"]), ("fresh", rec["comparison"])):
        print(tag, "extent", result["bytes"], "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "qualified", result["relocation_qualified"])
    print("CIE/CFI/personality/LSDA equal, call-site rows", len(rec["unwind"]["compiler"]["sites"]))
    print("38 compiler fields", dict(sorted(Counter(r["kind"] for r in rec["relocations"]).items())))
    print("referents", dict(sorted(Counter(r["outcome"] for r in outcome).items())))


if __name__ == "__main__":
    main()
