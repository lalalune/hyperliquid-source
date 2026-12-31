# SPDX-License-Identifier: MIT
"""Node #115. Verify the priority maintenance caller, four helpers and six incoming paths."""
import argparse
from collections import Counter
import copy
import json
import struct

from compile_prune import HERE, ROLES, SIBLING, build, compile_objects, extract, need, observer, sha, u
import byte_progress as bp
import unwind_registry as ur
import x86_115 as x

START, SIZE = 0x518E690, 2473
CALLS = [
    # Owner, call, base register used for the book+0x80 slab.
    (0x58E1400, 0x58E1A59, x.R15), (0x58E1F40, 0x58E2599, x.R15),
    (0x58E2A80, 0x58E3142, x.R14), (0x58E36C0, 0x58E3D82, x.R14),
    (0x5911890, 0x5911929, x.RBP), (0x5911B30, 0x5911BC9, x.RBP),
]


def callers(image):
    # Decode from each enclosing FDE boundary, including the RDX definition.
    destinations = set()
    for owner, site, book in CALLS:
        rows = x.decode_range(image, *image.exact_fde(owner))
        k, = [j for j, r in enumerate(rows) if r.va == site and r.op == "call"]
        destinations.add(rows[k].target)
        last = rows[k-1]
        need(last.a == ("r", x.RDX) and last.width == 8, "slab argument")
        if book == x.RBP:
            need(last.op == "mov" and last.b == ("r", x.R13), "insert register")
            last = rows[k-5]
            need(last.a == ("r", x.R13) and last.width == 8, "slab register")
        need(last.op == "lea" and last.b == ("m", book, None, 1, 128, False), "slab field")
    need(destinations == {START}, "inconsistent call destinations")


def anchors():
    # These addresses were already recorded by other comparisons. Match
    # the linked bodies to the actual definitions from this compilation.
    def record(packet, name):
        return json.loads((HERE.parent / packet / name).read_text())

    def row(records, ident):
        result, = [r for r in records["records"] if r["id"] == ident]
        return result["start"]

    removals = record("RE-001-node115-map-removal-references", "comparison.json")
    peers = record("RE-002-i3929-sysroot-peer-relocations", "comparison.json")
    family = record("RE-006-i3915-level-clone-family", "records.json")
    advance, = [r for r in family if "10dying_next" in r["symbol"]]
    return {
        "remove": row(removals, "node115-fp-foundation-map-demotion-4de02d0"),
        "occupied": row(removals, "node115-fp-foundation-map-removal-4da8860"),
        "collect": row(peers, "node115-rust-vendor-w5-rust-alloc-5ba3a60"),
        "advance": advance["start"],
    }


def sibling(image):
    # Use the prior, distinct slice build for all constants and external calls.
    rec, = json.loads((SIBLING / "records.json").read_bytes())["records"]
    base, end = image.exact_fde(rec["start"])
    need((base, end - base) == (0x23FEA20, 2792), "sibling extent")
    off = image.offset(base)
    data = image.blob[off:off + end - base]
    need(sha(data) == rec["target_body_sha256"], "sibling digest")
    targets = {}
    for r in rec["relocations"]:
        key = r["symbol"]
        if not ((key.startswith("const:") and len(key) == 22) or key in ("round", "_rjem_sdallocx", "_Unwind_Resume")):
            continue
        k = r["offset"]
        need(r["addend"] == -4 and r["width"] == 4, "sibling operand")
        dest = base + k + 4 + struct.unpack_from("<i", data, k)[0]
        if key.startswith("const:"):
            at = image.offset(dest)
            need(r["kind"] == 2 and dest == int(r["target"], 16)
                 and image.blob[at:at+8].hex() == key[6:], "sibling constant")
        elif key == "_Unwind_Resume":
            need(r["kind"] == 4 and dest == 0x63F0A50, "unwind import")
        else:
            need(r["kind"] == 9 and image.relative()[dest] == int(r["target"], 16), "sibling GOT")
        need(targets.setdefault(key, dest) == dest, "inconsistent sibling")
    need(len(targets) == 7, "sibling roles")
    return targets


def section(blob, row):
    off = row["offset"]
    body = blob[off:off + row["length"]]
    need(len(body) == row["length"] and sha(body) == row["sha256"], "object bytes")
    return body


def place(body, rows, helpers, shared):
    need(len(body) == SIZE, "observer extent")
    result, counts = bytearray(body), Counter()
    bound = {}
    end = 0
    for r in rows:
        k, symbol, kind = r["offset"], r["symbol"], r["kind"]
        need(k >= end and k+4 <= SIZE and body[k:k+4] == bytes(4), "unplaced field")
        need(r["addend"] == -4 and r["width"] == 4, "operand form")
        if kind == 2:
            key = "const:" + r["content"]
            need(symbol.startswith(".LCPI") and key in shared, "constant")
            dest = shared[key]
        elif symbol in ("round", "_rjem_sdallocx", "_Unwind_Resume"):
            key, dest = symbol, shared[symbol]
            need(kind == (4 if key == "_Unwind_Resume" else 9), "external call")
        else:
            key, = [k for k, fragment in ROLES.items() if fragment in symbol]
            need(kind == 4 and symbol == helpers[key][0], "helper identity")
            dest = helpers[key][1]
        if kind in (4, 9):
            op = b"\xe8" if kind == 4 else b"\xff\x15"
            need(body[k-len(op):k] == op, "call instruction")
        counts[key] += 1
        struct.pack_into("<i", result, k, dest + r["addend"] - (START + k))
        bound[k] = (key, dest)
        end = k+4
    need(all(counts[k] == 1 for k in ROLES), "helper count")
    need((counts["round"], counts["_rjem_sdallocx"], counts["_Unwind_Resume"]) == (2, 1, 1),
         "external count")
    need(sorted(n for k, n in counts.items() if k.startswith("const:")) == [2, 3, 3, 4], "constant count")
    return bytes(result), bound


def frame_for(row):
    frame = row["unwind"].copy()
    for field in ("cie", "cfa", "lsda"):
        if frame[field] is not None:
            frame[field] = bytes.fromhex(frame[field])
    if frame["types"] is not None:
        frame["types"] = tuple(frame["types"])
    return frame


def compare(target, blob, records, linked, locations, verbose=False):
    cursor = 0
    for name in ("prune", *ROLES):
        address = START if name == "prune" else locations[name]
        record = records[name]
        need(record["offset"] == cursor, "source offset")
        body = section(blob, record)
        cursor += len(body)
        frame = frame_for(record)
        want = target.frame(address)
        need(not u.differences(frame, want), "unwind")
        need(len(body) == want["range"], "extent")
        captured = target.body(address, len(body))
        stats = bp.compare(body, captured, record["fields"])
        need(stats["relocation_qualified"], "fixed bytes")
        if name == "prune":
            need(stats["non_relocation_bytes"] == 2393, "fixed count")
            need(linked == captured, "placement")
        if verbose:
            print(f"{name} {address:#x} {len(body)} raw {stats['raw_equal_bytes']} "
                  f"fixed {stats['non_relocation_bytes']} unwind {ur.frame_digest(frame)} "
                  f"LSDA {len(frame['lsda'] or b'')}")
    need(cursor == len(blob), "trailing object data")


def controls(target, blob, records, helpers, shared, linked, bound):
    row = records["prune"]
    body, fields = section(blob, row), row["fields"]
    wanted = target.body(START, SIZE)
    for r in fields:
        at = r["offset"]
        other = bytearray(body)
        other[at] ^= 1
        try:
            place(other, fields, helpers, shared)
        except ValueError as exc:
            need(str(exc) == "unplaced field", "unexpected field rejection")
        else:
            raise ValueError("nonzero relocation accepted")
        changed = [dict(f, addend=0) if f["offset"] == at else f for f in fields]
        try:
            place(body, changed, helpers, shared)
        except ValueError as exc:
            need(str(exc) == "operand form", "unexpected addend rejection")
        else:
            raise ValueError("wrong addend accepted")
    for name in list(helpers) + list(shared):
        links, symbols = helpers.copy(), shared.copy()
        if name in links:
            symbol, addr = links[name]
            links[name] = (symbol, addr + 1)
        else:
            symbols[name] += 1
        wrong, _ = place(body, fields, links, symbols)
        diff = {i for i, (a, b) in enumerate(zip(wrong, wanted)) if a != b}
        sites = {at for at, (label, _) in bound.items() if label == name}
        need(sites and sites <= diff <= {p+j for p in sites for j in range(4)}, "wrong destination")
    for k in ("cfa", "lsda"):
        original = frame_for(row)[k]
        for i in range(len(original)):
            data = bytearray(original)
            data[i] ^= 1
            need(u.differences(dict(frame_for(row), **{k: bytes(data)}), target.frame(START)) == [k],
                 "unwind corruption")
    for name in records:
        other = bytearray(blob)
        pos = records[name]["offset"]
        other[pos] ^= 1
        doc = copy.deepcopy(records)
        doc[name]["sha256"] = sha(other[pos:pos + doc[name]["length"]])
        try:
            compare(target, other, doc, linked, {k: v[1] for k, v in helpers.items()})
        except ValueError as exc:
            need(str(exc) == "fixed bytes", "unexpected code rejection")
        else:
            raise ValueError("fixed-byte corruption accepted")
    print("rejected 20 field writes, 20 wrong addends, 11 destination shifts, "
          "5 opcode flips and every main CFA/LSDA byte change")


def variants():
    for slab, outline in [(False, False), (False, True), (True, False)]:
        raw, _ = extract(observer(compile_objects(slab, outline)))
        print("slab", slab, "allow out-of-line remove_entry", outline, "extent", len(raw))
        if not (slab or outline):
            need(raw == (SIBLING / "bodies.bin").read_bytes(), "original slice comparison")
        else:
            need(len(raw) != SIZE, "source control")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    binary, doc, placed = (HERE / n for n in ("objects.bin", "records.json", "placed.bin"))
    if args.rebuild or args.write:
        blob, records = build()
    else:
        blob, records = binary.read_bytes(), json.loads(doc.read_bytes())
    target = u.load_target()
    image = x.Image(target.data)
    callers(image)
    locations = anchors()
    helpers = {name: (records[name]["symbol"], addr) for name, addr in locations.items()}
    shared = sibling(image)
    linked, bound = place(section(blob, records["prune"]), records["prune"]["fields"], helpers, shared)
    # The observer body is first read in compare, after all 20 fields have been resolved.
    compare(target, blob, records, linked, locations, verbose=True)
    for k, (name, address) in bound.items():
        print(f"+{k:#05x} {name} {address:#x}")
    print("six caller slab arguments, placed", len(linked), sha(linked))
    if args.controls:
        controls(target, blob, records, helpers, shared, linked, bound)
        if args.rebuild or args.write:
            variants()
    if args.write:
        binary.write_bytes(blob)
        doc.write_text(json.dumps(records, indent=2) + "\n")
        placed.write_bytes(linked)
    need(binary.read_bytes() == blob and json.loads(doc.read_bytes()) == json.loads(json.dumps(records)),
         "fresh build differs")
    need(placed.read_bytes() == linked, "stored placement differs")


if __name__ == "__main__":
    main()
