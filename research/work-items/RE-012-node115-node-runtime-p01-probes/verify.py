#!/usr/bin/env python3
"""Build the harness and compare its functions with node #115 (RE-012 node-runtime-p01 probes).

Every non-relocation byte of each window comes from the compiled harness. The four-byte
relocation fields of placed.bin are filled with destinations read out of #115 itself, so
those bytes are not independent evidence; see README.md.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CORE = ("foundation", "rust-core")
# Probes whose direct callees are opaque stand-ins (their bodies are not #115 code).
STANDIN_CALLEES = {"a280", "b280", "c297", "d113", "e338", "g438", "i419", "i419b", "m788", "k1058", "y913"}
# (key, mangled-name regex, size, (component, dependency), label, addresses)
SPEC = [
    ("g94", r"^_ZN4core3ptr\d+drop_in_place\$LT\$core\.\.array\.\.Guard\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$u5b\$u64", 94, CORE,
     "core drop_in_place::<core::array::Guard<Vec<T>>> (array clone unwind guard; T a 16-byte Copy stand-in)",
     (0x2c8eb50, 0x562a3a0)),
    ("a280", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.a280\.\.outer\.\.\$u7b\$\$u7b\$closure", 280,
     ("node-runtime", None), "drop_in_place of an async fn state machine (nested async fn inlined; layout stand-in)",
     (0x2ca1b80,)),
    ("b280", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.b280\.\.outer\.\.\$u7b\$\$u7b\$closure", 280,
     ("node-runtime", None), "drop_in_place of an async block future holding a stream (layout stand-in)",
     (0x2ac6e40,)),
    ("c297", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.c297\.\.outer\.\.\$u7b\$\$u7b\$closure", 297,
     ("node-runtime", None), "drop_in_place of an async fn future holding rocksdb options, a path and a DB (layout stand-in)",
     (0x2ac6d10, 0x2ca9d90, 0x5a5a3e0)),
    ("d113", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.d113\.\.afut\.\.\$u7b\$\$u7b\$closure", 113,
     ("node-runtime", None), "drop_in_place of four nested async fn futures (layout stand-in)",
     (0x2ac8ac0, 0x2cab890, 0x5a5bd80)),
    ("e338", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.e338\.\.efut\.\.\$u7b\$\$u7b\$closure", 338,
     ("node-runtime", None), "drop_in_place of an async fn future awaiting the d113 future, holding a Vec-or-BTreeMap enum (layout stand-in)",
     (0x2aa3e30, 0x2c8f290)),
    ("g438", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.g438\.\.gfut\.\.\$u7b\$\$u7b\$closure", 438,
     ("node-runtime", None), "drop_in_place of an async fn future awaiting a join-handle async block and two inner futures (layout stand-in)",
     (0x2abfa20,)),
    ("i419", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.i419\.\.S\$GT\$", 419,
     ("evm", None), "drop_in_place of a struct holding a Vec-or-BTreeMap enum and two Vecs (layout stand-in)",
     (0x29ede50,)),
    ("i419b", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.i419\.\.S\$GT\$", 419,
     ("node-runtime", None), "drop_in_place of a struct holding a Vec-or-BTreeMap enum and two Vecs (layout stand-in)",
     (0x5637fd0,)),
    ("m788", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.m788\.\.f\.\.\$u7b\$\$u7b\$closure", 788, CORE,
     "core drop_in_place of an async fn future with one suspend point (eight params, their copies, two Box<X>, an Option<BTreeMap>; layout stand-in)",
     (0x2a9f4a0,)),
    ("k1058", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.k1058\.\.f\.\.\$u7b\$\$u7b\$closure", 1058,
     ("node-runtime", None), "drop_in_place of an async fn future with two suspend points (a boxed future, then an inner async fn; 13 saved locals promoted to the prefix, 17 drop flags; layout stand-in)",
     (0x2ac67f0, 0x2ca8ff0)),
    ("y913", r"^_ZN4core3ptr\d+drop_in_place\$LT\$probes\.\.y913\.\.y\.\.\$u7b\$\$u7b\$closure", 913,
     ("node-runtime", None), "drop_in_place of an async fn future with three suspend points (two nested spawn-and-join futures, a future owning both Arc copies; layout stand-in)",
     (0x2a973a0,)),
]



def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, msg):
    if not ok:
        raise SystemExit("FAIL: " + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    """Minimal ELF64 little-endian reader."""

    def __init__(self, path):
        self.b = b = Path(path).read_bytes()
        need(b[:6] == b"\x7fELF\x02\x01", "not a 64-bit little-endian ELF")
        off, = struct.unpack_from("<Q", b, 0x28)
        size, num, strx = struct.unpack_from("<HHH", b, 0x3A)
        rows = [struct.unpack_from("<IIQQQQIIQQ", b, off + i * size) for i in range(num)]
        names = rows[strx][4]
        self.sec, self.byidx = dict(), rows
        for r in rows:
            e = names + r[0]
            self.sec[b[e:b.index(b"\0", e)].decode()] = r
        self.load = sorted((r[3], r[5], r[4]) for r in rows if r[2] & 2 and r[1] != 8)

    def read(self, addr, n):
        for a, z, o in self.load:
            if a <= addr and addr + n <= a + z:
                return self.b[o + addr - a:o + addr - a + n]
        raise SystemExit("FAIL: address %x is not file backed" % addr)

    def rela(self, name):
        r = self.sec[name]
        return struct.iter_unpack("<QQq", self.b[r[4]:r[4] + r[5]])

    def symbols(self):
        s = self.sec[".symtab"]
        st = self.byidx[s[6]][4]
        out = []
        for nm, info, _, shn, val, size in struct.iter_unpack("<IBBHQQ", self.b[s[4]:s[4] + s[5]]):
            e = st + nm
            out.append((self.b[e:self.b.index(b"\0", e)].decode(), info & 15, shn, val, size))
        return out


def build(target_dir):
    env = dict(os.environ, RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax")
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
           "--manifest-path", str(PACKET / "harness/Cargo.toml"), "--target-dir", str(target_dir)]
    subprocess.run(cmd, check=True, env=env, stdout=sys.stderr)
    return Elf(Path(target_dir) / "release/node-runtime-p01-probes")


def extract(elf):
    """key -> (bytes with zeroed fields, relocation rows with symbol names, compiled name)."""
    syms = elf.symbols()
    text = elf.sec[".text"]
    tidx = elf.byidx.index(text)
    starts = dict((v, n) for n, k, shn, v, z in syms if k == 2 and shn == tidx)
    rel = sorted(elf.rela(".rela.text"))
    keys = [r[0] for r in rel]
    out = dict()
    for key, pat, size, _, _, _ in SPEC:
        hits = [s for s in syms if s[1] == 2 and re.match(pat, s[0]) and s[4] == size]
        need(len(hits) == 1, "%s: %d compiled candidates" % (key, len(hits)))
        name, _, _, addr, _ = hits[0]
        body = bytearray(elf.read(addr, size))
        rows = []
        for off, info, add in rel[bisect.bisect_left(keys, addr):bisect.bisect_left(keys, addr + size)]:
            kind, sym = info & 0xFFFFFFFF, syms[info >> 32]
            label, dest = sym[0], sym[3] + add
            if sym[1] == 3:
                if dest + 4 in starts and sym[2] == tidx:
                    label, add = starts[dest + 4], -4
                else:
                    label = "section %d" % sym[2]
            rows.append(dict(offset=off - addr, kind=kind, addend=add, symbol=label))
            body[off - addr:off - addr + 4] = bytes(4)
        out[key] = (bytes(body), rows, name)
    return out


def witnesses():
    """Registered node #115 windows by start address, excluding this packet."""
    out = dict()
    for p in [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]:
        for w in json.loads(p.read_text())["windows"]:
            if w["target"] == "node115" and not w["evidence"].startswith(REL):
                out[w["start"]] = w["id"]
    return out


def place(bodies, tgt, with_names):
    """Fill relocation fields with destinations read from #115 and compare every window."""
    dyn = dict((o, a) for o, i, a in tgt.rela(".rela.dyn") if i & 0xFFFFFFFF == 8)
    known = witnesses() if with_names else dict()
    placed, records = b"", []
    for key, _, size, (component, dep), label, addrs in SPEC:
        body, rows, name = bodies[key]
        for start in addrs:
            target = tgt.read(start, size)
            out, seen, recs, dests = bytearray(body), dict(), [], []
            for r in rows:
                o = r["offset"]
                field, = struct.unpack_from("<i", target, o)
                dest = start + o + field + 4
                ident = (r["symbol"], r["kind"] in (9, 41, 42), r["addend"])
                need(seen.setdefault(ident, dest) == dest, "%s at %x: one referent, two destinations" % (key, start))
                struct.pack_into("<i", out, o, dest - 4 - start - o)
                recs.append(dict(offset=o, width=4, kind=r["kind"], addend=r["addend"]))
                final = dyn.get(dest) if r["kind"] in (9, 41, 42) else dest
                dests.append(dict(offset=o, symbol=r["symbol"], destination="%x" % dest,
                                  resolved=None if final is None else "%x" % final,
                                  registered_window=known.get(final)))
            need(len(set(seen.values())) == len(seen), "%s at %x: two referents, one destination" % (key, start))
            res = byte_progress.compare(body, target, recs)
            need(res["relocation_qualified"], "%s at %x differs" % (key, start))
            need(bytes(out) == target, "%s at %x: placed body differs" % (key, start))
            records.append(dict(
                id="node115-p01-probe-%x" % start, key=key, label="%s (0x%x)" % (label, start),
                component=component, dependency=dep, start=start, end=start + size,
                compiled_symbol=name, target_body_sha256=sha(target), source_body_sha256=sha(bytes(out)),
                source_offset=len(placed), length=size, unplaced_raw_equal_bytes=res["raw_equal_bytes"],
                relocation_bytes=res["relocation_bytes"], relocations=recs, destinations=dests))
            placed += bytes(out)
    return placed, records


def callees(elf, records, tgt):
    """Compiled direct callees against the #115 bytes at each window's call destination."""
    syms = dict((n, (v, z)) for n, k, shn, v, z in elf.symbols() if k == 2 and z)
    out = []
    for r in records:
        if r['key'] in STANDIN_CALLEES:
            out.append('%x: direct callees are opaque stand-ins, not compared' % r['start'])
            continue
        for x, d in zip(r['relocations'], r['destinations']):
            if x['kind'] in (9, 41, 42):
                continue
            v, z = syms[d['symbol']]
            diff = sum(a != b for a, b in zip(elf.read(v, z), tgt.read(int(d['destination'], 16), z)))
            need(diff == 0, 'callee of %x differs in %d bytes' % (r['start'], diff))
            out.append('%x -> %s %d bytes, 0 differing' % (r['start'], d['destination'], z))
    return out


def fde_check(tgt, records):
    """Each extent is exactly one .eh_frame FDE."""
    sec = tgt.sec[".eh_frame"]
    data, base, pos, have = tgt.b[sec[4]:sec[4] + sec[5]], sec[3], 0, dict()
    want = set(r["start"] for r in records)
    while pos + 4 <= len(data):
        n, = struct.unpack_from("<I", data, pos)
        if n in (0, 0xFFFFFFFF):
            pos += 4
            continue
        cie, = struct.unpack_from("<I", data, pos + 4)
        if cie:
            rel, size = struct.unpack_from("<iI", data, pos + 8)
            start = base + pos + 8 + rel
            if start in want:
                have[start] = start + size
        pos += 4 + n
    for r in records:
        need(have.get(r["start"]) == r["end"], "%x is not one FDE" % r["start"])


def rejected(body, target, rows):
    try:
        return not byte_progress.compare(body, target, rows)["relocation_qualified"]
    except (ValueError, AssertionError, SystemExit, KeyError):
        return True


def controls(placed, records, tgt):
    r = next(x for x in records if x["key"] == "g94")
    body = placed[r["source_offset"]:r["source_offset"] + r["length"]]
    target, rows = tgt.read(r["start"], r["length"]), r["relocations"]
    fields = set(i for x in rows for i in range(x["offset"], x["offset"] + 4))
    free = next(i for i in range(len(body)) if i not in fields)
    flip, zero = bytearray(body), bytearray(body)
    flip[free] ^= 1
    for i in fields:
        zero[i] = 0
    bad, moved = [dict(x) for x in rows], [dict(x) for x in rows]
    bad[0]["kind"] = 1
    moved[0]["offset"] += 8
    return dict(
        accepts_true_window=not rejected(body, target, rows),
        rejects_bitflip=rejected(bytes(flip), target, rows),
        rejects_moved_relocation=rejected(bytes(zero), target, moved),
        rejects_shifted_start=rejected(body, tgt.read(r["start"] + 4, len(body)), rows),
        rejects_bad_kind=rejected(body, target, bad),
        rejects_truncation=rejected(body[:-1], target, rows),
    )


def document(blob, placed, records, tgt):
    by = dict()
    for r in records:
        k = r["component"] + ("/" + r["dependency"] if r["dependency"] else "")
        by[k] = by.get(k, 0) + r["length"]
    return dict(
        work_item=PACKET.name, issue=3927, target_sha256=TARGET_SHA256,
        bodies_sha256=sha(blob), placed_sha256=sha(placed),
        destination_source="read from node #115 operands",
        summary=dict(window_count=len(records), total_bytes=len(placed), bytes_by_owner=by,
                     relocation_bytes=sum(r["relocation_bytes"] for r in records), non_relocation_diffs=0),
        negative_controls=controls(placed, records, tgt), records=records)


def pack(bodies):
    return b"".join(bodies[s[0]][0] for s in SPEC)


def committed():
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    blob, pos, out = (PACKET / "bodies.bin").read_bytes(), 0, dict()
    for s in SPEC:
        r = next(x for x in doc["records"] if x["key"] == s[0])
        rows = [dict(a, symbol=b["symbol"]) for a, b in zip(r["relocations"], r["destinations"])]
        out[s[0]] = (blob[pos:pos + s[2]], rows, r["compiled_symbol"])
        pos += s[2]
    need(pos == len(blob), "bodies.bin length")
    return doc, blob, out


def strip(rows):
    return [dict((k, v) for k, v in r.items() if k != "destinations") for r in rows]


def main():
    ap = argparse.ArgumentParser()
    for f in ("--self-test", "--write", "--double-build", "--list"):
        ap.add_argument(f, action="store_true")
    ap.add_argument("--target-dir")
    a = ap.parse_args()
    need(sha(TARGET.read_bytes()) == TARGET_SHA256, "target digest")
    tgt = Elf(TARGET)
    if a.self_test:
        doc, blob, bodies = committed()
        placed, records = place(bodies, tgt, False)
        fde_check(tgt, records)
        need(placed == (PACKET / "placed.bin").read_bytes(), "placed.bin")
        new = document(blob, placed, records, tgt)
        need(strip(new.pop("records")) == strip(doc["records"]), "records")
        need(all(new[k] == doc[k] for k in new), "record header")
        need(all(new["negative_controls"].values()), "negative controls")
        print(json.dumps(new, indent=1))
        return
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        elf = build(a.target_dir or tmp + "/a")
        bodies = extract(elf)
        if a.double_build:
            need(pack(extract(build(tmp + "/b"))) == pack(bodies), "second build differs")
            print("double build: identical bodies")
    placed, records = place(bodies, tgt, True)
    fde_check(tgt, records)
    for line in callees(elf, records, tgt):
        print("callee:", line)
    blob = pack(bodies)
    doc = document(blob, placed, records, tgt)
    need(all(doc["negative_controls"].values()), "negative controls: %s" % doc["negative_controls"])
    if a.write:
        (PACKET / "bodies.bin").write_bytes(blob)
        (PACKET / "placed.bin").write_bytes(placed)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    elif not a.list:
        need(blob == (PACKET / "bodies.bin").read_bytes(), "fresh build differs from bodies.bin")
        need(placed == (PACKET / "placed.bin").read_bytes(), "placed.bin")
    for r in records:
        named = sum(1 for d in r["destinations"] if d["registered_window"])
        print("%x %4d %-12s %-10s %d/%d destinations are registered windows  %s" % (
            r["start"], r["length"], r["component"], r["dependency"] or "-", named, len(r["destinations"]), r["label"]))
    print(json.dumps(doc["summary"]), json.dumps(doc["negative_controls"]))


if __name__ == "__main__":
    main()
