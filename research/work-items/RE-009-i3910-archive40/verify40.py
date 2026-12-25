"""Compare blind results, check prior measurements and reject redirected evidence."""
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

from common40 import (ARCHIVE, ENTRIES, HERE, ITEMS, SHA, View, check_form, digest, encode, inputs,
                      load, refs, require, same)
from project40 import project
from replay import score, verify as audit
import json40
import rmp40
import solve40


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return 1
    raise ValueError("accepted a corrupted control")


def read(p):
    return json.loads(p.read_bytes())


def prior(r, model, target):
    a = r["start"]
    raw = bytes.fromhex(model["body"])
    old = r["source"]
    p = old["offset"]
    b = Path(old["path"]).read_bytes()[p:p+old["length"]]
    same(old["body_sha256"], digest(b))
    same((a+len(b), len(b), digest(target)), (r["end"], len(raw), r["target_body_sha256"]))
    group, i, name = r["relocations"]["pointer"]
    rec = read(Path(r["evidence"]))[group][i]
    same((rec["start"], rec["end"]), (a, r["end"]))
    original = [(f["offset"], f.get("kind", f.get("type")), f["addend"], f.get("width", 4))
                for f in rec[name]]
    new = [(f["offset"], f["kind"], f["addend"], 4) for f in model["fields"]]
    same(original, new)
    offsets = {o+j for o, _, _, _ in new for j in range(4)}
    same(raw, bytes(0 if j in offsets else x for j, x in enumerate(b)), "old body vs compiler")
    diff = [i for i, (x, y) in enumerate(zip(b, target, strict=True)) if x != y]
    require(set(diff) <= offsets, "non-relocation difference")
    return dict(prior_diff=diff, prior_equal=len(raw)-len(diff), fixed_equal=len(raw)-len(offsets),
                compiler_equal=sum(x == y for x, y in zip(raw, target, strict=True)))


def history(target, forms):
    w = ITEMS
    j = w/"RE-009-i3910-journal-more"
    unplaced = read(j/"unplaced.json")
    h = w/"RE-009-i3910-storage-const-hex-reference-fixes"
    x = w/"RE-009-i3910-archive-cross"
    old, rows = {}, []
    for r in read(j/"helpers.json"):
        if int(r["start"], 16) not in forms:
            continue
        audit.check(target, r)
        a = int(r["start"], 16)
        same(r["sha256"], forms[a]["sha256"])
        same(unplaced[r["harness"].split("-")[-1]+"/"+r["start"]], forms[a]["body"])
        if r["harness"] == "journal-more-account":
            old[a] = r
    a = 0x3d3f240
    r, = [r for r in read(h/"records.json")["windows"] if r["start"] == a]
    old[a] = dict(r, start=hex(a), sha256=r["source_body_sha256"])
    off = r["source_offset"]
    same((h/"bodies.bin").read_bytes()[off:off+r["bytes"]].hex(), forms[a]["body"])
    old[ARCHIVE], = [r for r in read(w/"RE-009-i3910-primary-followup"/"children.json")
                     if r["start"] == hex(ARCHIVE)]
    archive_objects = read(x/"records.json")["objects"]
    enc = archive_objects["linked/encode"]
    a = forms[ARCHIVE]
    begin = enc["body_offset"]
    same((x/"bodies.bin").read_bytes()[begin:begin+enc["size"]].hex(), a["body"])
    same(enc["unwind"], a["frame"])
    same((enc["file"], enc["index"], enc["symbols"]), (a["file"], a["index"], a["names"]))
    for f, g in zip(enc["relocations"], a["fields"], strict=True):
        same((f["offset"], f["symbol"], f["kind"], f["addend"]),
             (g["offset"], g["symbol"], g["kind"], g["addend"]))
    # A compiled, same-width wrong key has identical parent code. The literal contract rejects it.
    bad = archive_objects["link_label/encode"]
    same(bad["body_sha256"], a["sha256"])
    alt = copy.deepcopy(a)
    for f in alt["fields"]:
        if f["kind"] == 2:
            same(f["compiled"]["data"], enc["data"][str(f["offset"])])
            f["compiled"]["data"] = bad["data"][str(f["offset"])]
    require(any(f["compiled"].get("data") == b"receiptz".hex() for f in alt["fields"]), "wrong-key control")
    rejected(rmp40.bindings, alt)

    changes = []
    for start, model in forms.items():
        h = old[start]
        audit.check(target, h)
        same(h["sha256"], model["sha256"])
        fields = []
        for f, previous in zip(model["fields"], h["fields"], strict=True):
            same((f["offset"], f["kind"], f["delta"]),
                 (previous["offset"], previous["kind"], previous["delta"]))
            if f["compiled"] != previous["compiled"]:
                same(previous["class"], "other")
                changes.append([hex(start), hex(f["offset"]), previous["compiled"]["size"], f["compiled"]["size"]])
            # Preserve each earlier class. A different helper is still a negative result.
            fields.append(dict(offset=f["offset"], kind=f["kind"], delta=f["delta"], compiled=f["compiled"],
                               to=previous["to"], **{"class": previous["class"]}))
        row = dict(start=hex(start), bytes=model["size"], sha256=model["sha256"],
                   harness="RE-009-i3910-archive40/"+model["group"], symbol=refs.plain(model["names"][0]),
                   fields=fields)
        audit.check(target, row)
        same(score(row), score(h))
        rows.append(row)
    same(changes, [[hex(ARCHIVE), "0xa6", 242, 762], [hex(ARCHIVE), "0x133", 27, 924]])
    return rows, changes


def records(target, forecast, forms):
    frames, pieces = forecast["frames"], {}
    for a, r in forms.items():
        frame = frames[hex(a)]
        observed = target.elf.frame(a)
        same(int(frame["fde"], 16), observed["fde"])
        same(int(frame["cie"], 16), observed["cie_va"])
        same(observed["range"], r["size"])
        same(observed["cfa"].hex(), r["frame"]["cfa"])
        require(observed["lsda"] is observed["personality"] is None, "unexpected LSDA or personality")
        for k in ("header", "fde", "cie"):
            p, b = int(frame[k], 16), bytes.fromhex(frame[k+"_bytes"])
            same(b, target.read(p, len(b)), "record placement")
            pieces[p] = b
    same((len(pieces), sum(map(len, pieces.values()))), (11, 400))
    return pieces


def incoming(v, forecast):
    sources = rmp40.relative_sources(v, ENTRIES, False)
    json_peers = forecast["json"]["peers"]
    expected = {0x3d3f240: [(int(json_peers["contract"], 16), 0x55)],
                0x3d40850: [(int(json_peers["slot"], 16), 0x5e), (0x38dd130, 0x59)],
                0x4652d10: [(0x38dd130, 0x35c)], 0x465c560: [(0x38dd130, 0x234)],
                ARCHIVE: [(0x5828a30, 0x225), (0x5828a30, 0x2f7)]}
    same(dict(sources), expected, "external direct callers")
    require(not set(v.dynamic.values()).intersection(ENTRIES), "extra relative address")
    store = {pc-0x5828a30: (m, x) for pc, n, m, x in v.decode(0x5828a30)}
    checks = {0x1c6: ("movzx", "eax, byte ptr [r15 + 0x40]"), 0x1cb: ("cmp", "eax, 0x17"),
              0x1d3: ("jae", "0x5828ccd"), 0x201: ("mov", "dword ptr [rsp + 0x88], 0x400"),
              0x29d: ("mov", "ecx, 0x1c800000"), 0x2a2: ("bt", "ecx, eax"),
              0x2a5: ("jae", "0x5828c09"), 0x2d3: ("mov", "dword ptr [rsp + 0x88], 0x1000400")}
    same({o: store[o] for o in checks}, checks)
    return {hex(k): [[hex(a), hex(off)] for a, off in val] for k, val in sources.items()}


def verify(target, forecast, loaded, v, forms):
    # Keep the old registered bodies distinct from the new zero-field ET_REL objects.
    old = load("previous.json")
    rows, changes = history(target, forms)
    observed = []
    for r, window, row in zip(old, forecast["windows"], rows, strict=True):
        a = r["start"]
        same(hex(a), window["start"])
        n = ENTRIES[a]
        raw = target.elf.body(a, n)
        off = window["source_offset"]
        same(raw, loaded[off:off+n], "full raw body")
        same(digest(raw), window["sha256"])
        summary = prior(r, forms[a], raw)
        mismatch = []
        for f, info in zip(row["fields"], window["fields"], strict=True):
            dest, name = target.destination(a, f["offset"], f["kind"], f["delta"])
            require(name is None and f["to"] == hex(dest), "reference")
            site = int(info["address"], 16)
            same(v.dynamic[site] if f["kind"] == 9 else site, dest)
            if f["class"] == "other":
                mismatch.append([hex(f["offset"]), hex(dest), f["compiled"]["size"], v.extents[dest]])
        observed.append(dict(id=r["id"], start=hex(a), size=n, masks=[], equal=n, **summary,
                             source_offset=off, placed_sha256=digest(raw), classes=dict(Counter(
                                 f["class"] for f in row["fields"])), references=score(row),
                             fields=len(row["fields"]), different_helpers=mismatch))
    same([r["references"] for r in observed], [5, 5, 10, 15, 8])
    same(sum(r["prior_equal"] for r in observed), 2121)
    same(sum(r["fixed_equal"] for r in observed), 2109)
    same(sum(r["equal"] for r in observed), len(loaded))
    return rows, dict(target_sha256=SHA, windows=observed, equal=len(loaded), placed_sha256=digest(loaded),
                      incoming=incoming(v, forecast), changed_compiled_helpers=changes,
                      unwind_bytes=sum(map(len, records(target, forecast, forms).values())))



def main():
    import controls40
    print("Python", sys.version.split()[0], "capstone", capstone.__version__, "numpy", np.__version__)
    target = refs.Target()
    same(digest(target.elf.data), SHA)
    print("Linux x86-64 node #115", SHA)
    forms, peers = inputs()
    prediction = load("prediction.json")
    placed = (HERE/"placed.bin").read_bytes()
    for fill in (0, 0x90, 0xcc):
        image, result = solve40.predict(target, fill)
        same((image, result), (placed, prediction), "redacted solve")
        print(f"hidden {fill:#04x} {len(image)} bytes {digest(image)}")
    # Prediction is now frozen. Consult original dossiers, target instructions and metadata.
    same(encode(project()), (HERE/"peers.json").read_bytes(), "detached peers")
    v = View(target, forms, 0xcc)
    same(solve40.metadata(v, forms, 0xcc), prediction["frames"])
    rows, details = verify(target, prediction, placed, v, forms)
    for r in details["windows"]:
        print(r["start"], "prior", r["prior_equal"], "placed", r["equal"], "of", r["size"],
              "audit", r["references"], "of", r["fields"], "masks", r["masks"])
    print("full text", len(placed), "gain", sum(len(r["prior_diff"]) for r in details["windows"]),
          "unwind", details["unwind_bytes"])
    print("different archive helpers [offset, address, compiler size, #115 size]")
    for mismatch in details["windows"][-1]["different_helpers"]:
        print(*mismatch)
    pieces = records(target, prediction, forms)
    checks = controls40.controls(target, v, forms, peers, rows, prediction, pieces, placed)
    print("controls", sum(checks.values()), checks)
    for name, value in (("records.json", rows), ("comparison.json", details), ("controls.json", checks)):
        if len(sys.argv) == 2:
            out = Path(sys.argv[1])
            require(out.resolve() != HERE, "use a separate scratch directory")
            (out/name).write_bytes(encode(value))
        else:
            same((HERE/name).read_bytes(), encode(value), name)
    print("all checks passed")


if __name__ == "__main__":
    main()
