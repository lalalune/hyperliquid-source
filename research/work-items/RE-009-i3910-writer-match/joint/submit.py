#!/usr/bin/env python3
"""A joint build with the same two Entry predictions and the matching DB implementation."""
import json
from pathlib import Path
import struct
import sys

import check_joint as joint
from place import DYN, FRAMES, RESUME, SHA, disjoint, edges, function, one, put, read, sha, target, word

sys.path.insert(0, str(joint.HERE.parent.parent / "RE-009-i3910-checkpoint-rayon"))
from census import lookup

SIBLING = 0x2a0e680
BLOCK = 0x5828a30


def db(folder):
    # Follow the compiler call in each object and in the linked .text.
    linked = joint.linked(folder)
    names = set()
    for writer in joint.KINDS:
        obj = function(folder, writer)
        off, s = joint.find(obj, "DBWithThreadModeInnerE5write")
        x, body = linked[writer]
        assert body[off-1] == 232 and x + off + 4 + word(body, off) == linked[s][0]
        names.add(s)
    return function(folder, one(names))


def constant(folder, s, dest):
    raw, path = lookup(folder, s, False)
    if path is None:
        assert raw == b"Could not create RocksDB write options" == disjoint(dest, len(raw))
        return "write options panic"
    assert path.endswith(b"rocksdb-0.21.0/src/db_options.rs")
    assert raw == struct.pack("<QQII", 0, len(path), 3195, 9)
    mode, va = DYN[dest]
    assert mode == "relative" and disjoint(dest, 24) == struct.pack("<QQII", 0, 63, 3195, 9)
    assert disjoint(va, 63).endswith(b"z_vendor/rocksdb/src/db_options.rs")
    return "db_options.rs:3195:9"


def predict(folder, sibling):
    dest = edges(BLOCK)[0x5828e9a]
    alt, ar, af, al = db(sibling)
    tf, body = target(SIBLING)
    assert len(body) == len(alt) == 370
    assert af[12:17] == tf[12:17] and af[21:] == tf[21:] + bytes(4)
    assert al == disjoint(FRAMES[SIBLING] + 17 + word(tf, 17), len(al))
    mask = {off + j for off in ar for j in range(4)}
    assert len(mask) == 72
    assert all(y == x or i in mask for i, (x, y) in enumerate(zip(alt, body)))
    b, r, f, l = db(folder)
    assert len(b) == 373 and len(f) == 80 and len(l) == 28
    out = bytearray(b)
    fields = []
    for (off, rel), (old, other) in zip(sorted(r.items()), sorted(ar.items()), strict=True):
        assert rel == other
        s, k, a = rel
        assert a == -4 and b[off:off+4] == alt[old:old+4] == bytes(4)
        where = SIBLING + old + word(body, old) - a
        if k == 4:
            assert s == "_Unwind_Resume" and where == RESUME
            binding = s
        elif k == 9:
            how, linked = DYN[where]
            assert (how == "glob" and s == linked) or (how == "relative" and linked in FRAMES)
            binding = [how, hex(linked) if isinstance(linked, int) else linked]
        else:
            assert k == 2
            binding = constant(folder, s, where)
        struct.pack_into("<i", out, off, where + a - dest - off)
        fields.append(dict(off=off, sibling=old, symbol=s, kind=k, addend=a,
                           destination=hex(where), binding=binding))
    # The next FDE is the already identified block writer. Its table starts
    # immediately after this 28-byte LSDA. Carry the shared CIE backward.
    next_fde = FRAMES[BLOCK]
    after = target(BLOCK)[0]
    frame = next_fde - len(f)
    cie = next_fde + 4 - word(after, 4)
    lsda = next_fde + 17 + word(after, 17) - len(l)
    assert FRAMES[dest] == frame and cie == 0x103d604
    cf = bytearray(f)
    struct.pack_into("<i", cf, 4, frame+4-cie)
    struct.pack_into("<i", cf, 8, dest-frame-8)
    struct.pack_into("<i", cf, 17, lsda-frame-17)
    return dict(address=hex(dest), raw=b.hex(), placed=out.hex(), fields=fields,
                sibling=hex(SIBLING), sibling_source_sha256=sha(alt),
                sibling_target_sha256=sha(body), fde=hex(frame), source_fde=f.hex(),
                placed_fde=cf.hex(), lsda=hex(lsda), lsda_hex=l.hex())


def main(path):
    print("Linux x86-64 #115", SHA)
    a, b, old = path / "typed15", path / "reverse15", path / "typed"
    info, src = joint.project(a)
    assert joint.project(b)[0] == info
    report = predict(a, old)
    assert predict(b, old) == report
    put(path / "submit.json", dict(target_sha256=SHA, writers=info["branches"],
                                  translation=info["translation"], db=report))
    print("15-CGU prediction", sha((path / "submit.json").read_bytes()))
    print("15-CGU translations", info["translation"])
    expected = json.loads((path / "verified.json").read_text())
    assert expected == dict(target_sha256=SHA, results=joint.validate(info, src))
    addr = int(report["address"], 16)
    fd, body = target(addr)
    raw, placed = [bytes.fromhex(report[k]) for k in ("raw", "placed")]
    assert body == placed and fd.hex() == report["placed_fde"]
    assert read(int(report["lsda"], 16), 28).hex() == report["lsda_hex"]
    assert len(report["fields"]) == 18
    for r in report["fields"]:
        wrong = bytearray(placed)
        off = r["off"]
        struct.pack_into("<i", wrong, off, word(wrong, off) + 1)
        assert wrong != body
    print(hex(addr), "DB write", sum(x == y for x, y in zip(body, raw)), "raw,",
          len(body)-4*len(report["fields"]), "nonfield,", len(body), "placed, FDE",
          len(fd), "LSDA", len(bytes.fromhex(report["lsda_hex"])), "18 redirects rejected")
    # One configuration can preserve the submit function while losing the true trackers.
    small = path / "typed8"
    assert db(small)[0] == raw
    for name in joint.KINDS:
        obj = function(small, name)
        assert obj[0] == src[name][0]
        entry = joint.find(obj, "14or_insert_with")[1]
        size = len(function(small, entry)[0])
        assert size == 1357
        print("8-CGU control", name, "and DB match, tracker", size, "rejected")
    print("16-CGU control", len(db(old)[0]), "byte DB matches sibling, rejects archive DB")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
