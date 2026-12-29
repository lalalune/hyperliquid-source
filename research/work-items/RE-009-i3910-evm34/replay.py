#!/usr/bin/env python3
"""Reproduce four whole-function placements, keeping every covered .text byte unreadable."""
import argparse
import copy
import json
from pathlib import Path
import struct

import barriers
import disjoint
from compiler import HERE, PRIOR, pair, place, require, sha, witness
from disjoint import HIDDEN, ACCOUNT, COMMIT, JSON, VISIT

PACKET = Path("research/work-items/RE-009-i3910-evm34")


def blob(v):
    return (json.dumps(v, indent=2) + "\n").encode()


def rows_at(meta, key="pointer"):
    value = json.loads(Path(meta["path"]).read_bytes())
    for step in meta[key]:
        value = value[step]
    return value


def inputs(data):
    # Only called after all predicted bodies have been compared. The historic
    # comparison reports include target destinations and are not placement inputs.
    for line in (HERE / "INPUTS.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split("  ")
        require(sha(Path(path).read_bytes()) == digest, "changed input " + path)
    for x in data.values():
        spec = x["geometry"]
        rels = rows_at(spec)
        if "extra" in spec:
            rels += rows_at(spec, "extra")
        projection = [dict(offset=r["offset"], width=r.get("width", 4),
                           kind=r.get("kind", r.get("type")), addend=r["addend"],
                           symbol=r.get("symbol", r.get("object_symbol", ""))) for r in rels]
        require(sorted(projection, key=lambda r: r["offset"]) == x["relocations"], "compiler field projection")


def link(a, x, dest):
    raw = disjoint.body(x)
    rels, out = x["relocations"], bytearray(raw)
    # The existing bounded candidate supplies the 33 previously placed
    # commit fields. The optional --fresh run independently regenerates them.
    if a == COMMIT:
        unit, identity = pair((HERE / "private-unit.bin").read_bytes())
        real = unit.relocations(identity["main_section"])
        bounded = (PRIOR / "bounded.bin").read_bytes()
        require(len(bounded) == len(raw) and set(dest) == {0x7b7, 0x835}, "prior commit fields")
        require(witness.compare(raw, bounded, rels)["relocation_qualified"], "bounded geometry")
        for r in rels:
            off = r["offset"]
            if off in dest:
                require(bounded[off:off+4] == bytes(4), "blank box fields")
            else:
                dest[off] = a+off+struct.unpack_from("<i", bounded, off)[0]-r["addend"]
    require({r["offset"] for r in rels} == set(dest), "all compiler operands")
    names, fields = {}, []
    for r in rels:
        off, add, name = r["offset"], r["addend"], r["symbol"]
        if a == COMMIT:
            # Two anonymous data symbols were both printed as "section" by the old report.
            kind, name, addend = real[off]
            require((kind, addend) == (r["kind"], add), "commit RELA geometry")
        value = dest[off]
        require(r["width"] == 4 and r["kind"] in (2, 4, 9) and
                names.setdefault(name, value) == value, "consistent compiler symbol")
        struct.pack_into("<i", out, off, value + add - a - off)
        fields.append(dict(**r, address=hex(value), encoded=out[off:off+4].hex()))
    return bytes(out), fields


def controls(t, a, x, predictions, pool, proof):
    raw, actual = disjoint.body(x), t.body(a)
    rels = x["relocations"]
    require(len(raw) == len(actual) and actual == predictions[a], "exact body")
    for i in range(len(raw)):
        changed = bytearray(predictions[a])
        changed[i] ^= 1
        require(changed != actual, "bit mutation")
    require(t.read(a+1, len(actual)) != predictions[a], "shifted start")
    require(predictions[a][:-1] != actual, "truncation")
    for r in rels:
        changed = bytearray(predictions[a])
        changed[r["offset"]] ^= 1
        require(witness.compare(raw, changed, rels)["relocation_qualified"] and changed != actual,
                "qualified field corruption")

    def one(changes):
        changed = bytearray(predictions[a])
        for off, new_symbol in changes.items():
            struct.pack_into("<i", changed, off, new_symbol-a-off-4)
        require(changed != actual and witness.compare(raw, changed, rels)["relocation_qualified"],
                "competing placement")

    alternatives = []
    if a == COMMIT:
        for v in pool:
            if v == int(proof["private"]["selected"], 16):
                continue
            for offs in ((0x7b7,), (0x835,), (0x7b7, 0x835)):
                one({o: v for o in offs})
            alternatives.append(hex(v))
    elif a == VISIT:
        current = t.external(a)[0x68][1]
        bounds = {s["name"]: (s["address"], s["address"]+s["size"]) for s in t.sections}
        start, stop = bounds[".data.rel.ro"]
        lo, hi = bounds[".rodata"]
        for slot, pointer in sorted(t.relative.items()):
            if start <= slot <= stop-16 and lo <= pointer <= hi-7 \
                    and t.read(pointer, 7) == b"Reth115" and t.read(slot+8, 8) == struct.pack("<Q", 7) \
                    and slot != current:
                one({0x68: slot})
                alternatives.append(hex(slot))
    elif a == JSON:
        current = t.external(a)[0x3c4][1]
        for slot, pointer in sorted(t.relative.items()):
            if pointer == t.relative[current] and slot != current and t.read(slot+8, 16) == t.read(current+8, 16):
                one({0x3c4: slot})
                alternatives.append(hex(slot))
        pos = -1
        s = t.section(t.external(a)[0xfe][1])
        text = t.read(s["address"], s["size"])
        while True:
            pos = text.find(b"NoEvmDb", pos+1)
            if pos < 0:
                break
            if s["address"] + pos != t.external(a)[0xfe][1]:
                one({0xfe: s["address"] + pos})
                alternatives.append(hex(s["address"] + pos))
    else:
        extra = proof["writers"]["alternatives"]
        for competing in ({0x67: extra["whole"] + 16, 0x6f: extra["whole"]},
                          dict(zip((0x129, 0x216), extra["other_pair"])),
                          {0x104: t.external(a)[0x14a][1], 0x14a: t.external(a)[0x104][1]}):
            one(competing)
            alternatives.append({hex(o): hex(v) for o, v in competing.items()})
    require(len(alternatives) == {COMMIT: 8, VISIT: 3, JSON: 31, ACCOUNT: 3}[a], "competing placements")
    return dict(single_bit_bytes=len(raw), shifted=1, shortened=1,
                qualified_field_corruptions=len(rels), alternatives=alternatives,
                rejected_candidates=len(alternatives) * (3 if a == COMMIT else 1))


def verify(t, data, predictions, fields, pool, proof, fresh):
    previous = json.loads((HERE / "prior.json").read_text(encoding="utf-8"))
    originals = {x["start"]: x for x in previous["windows"]}
    require(set(originals) == set(HIDDEN), "prior selection")
    placed, entries, changes = bytearray(), [], []
    for a, n in HIDDEN.items():
        x, w, new = data[a], originals[a], predictions[a]
        src = w["source"]
        old = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
        surviving = rows_at(w["relocations"])
        require(sha(old) == src["body_sha256"] and w["component"] == "evm"
                and w["target"] == "node115" and w["end"] == a+n, "prior row")
        require(witness.compare(old, new, surviving)["relocation_qualified"], "prior field preservation")
        live = {r["offset"] for r in surviving}
        original = disjoint.body(x)
        require(witness.compare(original, new, x["relocations"])["relocation_qualified"], "compiler equality")
        require(t.body(a) == new and sha(new) == w["target_body_sha256"], "unmasked prediction")
        actual = t.external(a)
        require(set(actual) == {o["offset"] for o in fields[a]}, "decoded target fields")
        for r in fields[a]:
            op, addr = actual[r["offset"]]
            require(addr == int(r["address"], 16) + r["addend"] + 4, "resolved address")
            r.update(pc=hex(op.address), prior_open=r["offset"] in live)
        controls_row = controls(t, a, x, predictions, pool, proof)
        change = copy.deepcopy(w)
        change.pop("relocations")
        change.update(source=dict(path=str(PACKET / "placed.bin"), encoding="binary", offset=len(placed),
                                  length=n, body_sha256=sha(new)),
                      source_kind="first-party clean-room rebuild",
                      evidence=str(PACKET / "records.json"),
                      boundary_basis=f"Whole node #115 FDE, independent Rust 1.95.0 function and {len(fields[a])} compiler fields. "
                                     "Four EVM callers withheld during prediction. See the packet for layout assumptions.",
                      prior_candidate=w)
        delta = [i for i, (l, r) in enumerate(zip(old, new)) if l != r]
        frame = t.fdes[a]
        entries.append(dict(id=w["id"], start=a, end=a+n, fde=frame["fde"], offset=len(placed),
                            source_sha256=sha(original), prior_sha256=sha(old), target_sha256=sha(new),
                            prior_equal=n-len(delta), prior_differences=delta, prior_open=len(live),
                            fields=fields[a], raw_equal_bytes=n, controls=controls_row))
        placed.extend(new)
        changes.append(change)
    inputs(data)
    if fresh:
        place.controls(t, *fresh)
    require(sum(r["prior_equal"] for r in entries) == 3829 and len(placed) == 3937 and
            sum(r["prior_open"] for r in entries) == 33 and sum(len(r["fields"]) for r in entries) == 71,
            "prior coverage")
    return bytes(placed), entries, dict(windows=changes)


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh", action="store_true", help="also compile all 35 commit fields on Linux")
    parser.add_argument("--export", type=Path, help="export to a separate directory")
    parser.add_argument("--proposals", type=Path, help="write replacement rows outside the packet")
    args = parser.parse_args()
    t = disjoint.Four()
    data = {int(k, 16): x for k, x in json.loads((HERE / "compiler.json").read_text(encoding="utf-8")).items()}
    plan, writers = disjoint.derive(t, data)
    choice, pool, private = barriers.private(t)
    plan[COMMIT] = {off: choice for off in private["object"]["references"]}
    predictions, fields = {}, {}
    print("Linux x86-64 node #115", witness.SHA)
    for a in HIDDEN:
        predictions[a], fields[a] = link(a, data[a], plan[a])
        print("sealed", hex(a), len(predictions[a]), len(fields[a]), sha(predictions[a]))
    fresh = barriers.full(t, predictions[COMMIT], choice) if args.fresh else None
    calibration = barriers.calibrate(t, pool)
    proof = dict(private=private, calibration=calibration, writers=writers)
    print("private drop", hex(choice), "external calibration", len(calibration))
    t.unseal()
    placed, entries, changes = verify(t, data, predictions, fields, pool, proof, fresh)
    report = dict(target_sha256=witness.SHA, placed_sha256=sha(placed), records=entries, proof=proof)
    for row in entries:
        print(hex(row["start"]), "prior", row["prior_equal"], "now", row["raw_equal_bytes"],
              "other placements rejected", row["controls"]["rejected_candidates"])
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    for name, content in (("records.json", blob(report)), ("placed.bin", placed)):
        if args.export:
            (args.export / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "replay drift " + name)
        print(name, sha(content))
    if args.proposals:
        args.proposals.write_bytes(blob(changes))
    print("4/4 FDEs, 3937/3937 unmasked bytes, 33 prior open fields, 71 field and 3937 byte controls")


if __name__ == "__main__":
    run()
