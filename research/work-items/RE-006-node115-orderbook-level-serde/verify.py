#!/usr/bin/env python3
"""Build the order-book price level writer and compare every instance with node 115.

  verify.py                re-check the committed records against the target
  verify.py --rebuild      also rebuild the harness and require identical bodies
  verify.py --generate     rebuild and rewrite bodies.bin and records.json
  verify.py --self-test    also run the negative controls
"""
import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_64, R_PLT32 = 1, 4
CRATE = "orderbook_level_serde"


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if hashlib.sha256(self.data).hexdigest() != TARGET_SHA:
            raise RuntimeError("target digest mismatch")
        self.secs = [s for s in sections(self.data) if s["address"]]
        _, fdes = eh_frame_records(self.data)
        self.fde = {f["start"]: f["end"] for f in fdes}

    def at(self, va, size):
        for s in self.secs:
            if s["address"] <= va < s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return s["name"], self.data[o : o + size]
        return None, b""

    def body(self, va):
        return self.at(va, self.fde[va] - va)[1]

    def operand(self, at):
        return at + 4 + struct.unpack("<i", self.at(at, 4)[1])[0]


def functions(path):
    """Yield (symbol, body, relocations) for each function of one object file."""
    b = path.read_bytes()
    if b[:4] != b"\x7fELF":
        return
    shoff = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(count)]

    def text(base, off):
        return b[base + off : b.index(0, base + off)].decode()

    tabs = [s for s in secs if s[1] == 2]
    if not tabs:
        return
    strs = secs[tabs[0][6]][4]
    syms = [struct.unpack_from("<IBBHQQ", b, tabs[0][4] + 24 * i) for i in range(tabs[0][5] // 24)]
    relas = {s[7]: s for s in secs if s[1] == 4}
    for i, s in enumerate(secs):
        if not text(secs[names][4], s[0]).startswith(".text"):
            continue
        rels = []
        if i in relas:
            r = relas[i]
            for o in range(r[4], r[4] + r[5], 24):
                off, info, add = struct.unpack_from("<QQq", b, o)
                sym = syms[info >> 32]
                # Section symbols are unnamed; the section carries the item name.
                name = text(strs, sym[0]) if sym[0] else text(secs[names][4], secs[sym[3]][0])
                name = name.removeprefix(".text.")
                const = None
                if 0 < sym[3] < count and text(secs[names][4], secs[sym[3]][0]).startswith(".rodata"):
                    d = secs[sym[3]]
                    const = b[d[4] + sym[4] + add + 4 : d[4] + d[5]]
                rels.append((off, info & 0xFFFFFFFF, add, name, const))
        for y in syms:
            if y[3] == i and y[1] & 15 == 2 and y[5]:
                lo, hi = y[4], y[4] + y[5]
                yield text(strs, y[0]), b[s[4] + lo : s[4] + hi], [
                    {"offset": o - lo, "width": 8 if t == R_64 else 4, "kind": t, "addend": a, "symbol": n, "const": c}
                    for o, t, a, n, c in rels
                    if lo <= o < hi
                ]


def build():
    if "registry+" in (PACKET / "harness/Cargo.lock").read_text():
        raise RuntimeError("harness/Cargo.lock names a registry package")
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
        env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=out, RUSTFLAGS="-C save-temps")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        cmd += ["--manifest-path", str(PACKET / "harness/Cargo.toml")]
        run = subprocess.run(cmd, env=env, cwd=str(ROOT), capture_output=True, text=True)
        if run.returncode:
            raise RuntimeError(run.stderr[-3000:])
        found, rodata = {}, {}
        for p in sorted(Path(out, "release/deps").glob(CRATE + "-*.rcgu.o")):
            if not p.name.endswith(".rcgu.o.rcgu.o"):
                for name, body, rels in functions(p):
                    found.setdefault(name, (body, rels))
                rodata.update(rodata_symbols(p))
        for body, rels in found.values():
            for r in rels:
                if r["const"] is None and r["symbol"] in rodata:
                    r["const"] = rodata[r["symbol"]][r["addend"] + 4 :]
        return found


def rodata_symbols(path):
    """Map each named symbol defined in a .rodata section to the bytes from it to the section end.

    A literal defined in another codegen unit is an undefined symbol in the user's object.
    """
    b = path.read_bytes()
    if b[:4] != b"\x7fELF":
        return {}
    shoff = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(count)]

    def text(base, off):
        return b[base + off : b.index(0, base + off)].decode()

    tabs = [s for s in secs if s[1] == 2]
    if not tabs:
        return {}
    strs = secs[tabs[0][6]][4]
    out = {}
    for i in range(tabs[0][5] // 24):
        y = struct.unpack_from("<IBBHQQ", b, tabs[0][4] + 24 * i)
        if y[0] and 0 < y[3] < count and text(secs[names][4], secs[y[3]][0]).startswith(".rodata"):
            d = secs[y[3]]
            out[text(strs, y[0])] = b[d[4] + y[4] : d[4] + d[5]]
    return out


def equal(target, va, body, rels):
    if target.fde.get(va) != va + len(body):
        return False
    return not compare(body, target.body(va), rels)["non_relocation_difference_offsets"]


def resolve(target, va, body, rels, built):
    """Describe what each operand reaches in the target; raise when it cannot be right."""
    out = []
    for r in rels:
        if r["kind"] == R_64:
            raise RuntimeError("absolute relocation in %s" % hex(va))
        dest = target.operand(va + r["offset"])
        sec = target.at(dest, 1)[0]
        row = {k: r[k] for k in ("offset", "width", "kind", "addend", "symbol")}
        row.update(destination=dest, section=sec)
        if r["kind"] == R_PLT32 and sec.startswith(".plt") and r["symbol"] == "_Unwind_Resume":
            row["plt"] = True
        elif r["kind"] == R_PLT32:
            if dest not in target.fde:
                raise RuntimeError("%s calls %s, not a function start" % (hex(va), hex(dest)))
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                row["callee_equal"] = equal(target, dest, *built[r["symbol"]])
        elif r["const"]:
            if sec != ".rodata" or target.at(dest, len(r["const"]))[1] != r["const"]:
                raise RuntimeError("%s+%d: constant %r differs" % (hex(va), r["offset"], r["const"]))
            row["constant"] = r["const"].decode("latin1")
        elif sec not in (".got", ".data.rel.ro"):
            raise RuntimeError("%s+%d: operand reaches %s" % (hex(va), r["offset"], sec))
        out.append(row)
    return out


def check_operands(records):
    """Each imported symbol must reach one GOT slot in every copy."""
    seen = {}
    for rec in records:
        for r in rec["relocations"]:
            if r["section"] == ".got" and seen.setdefault(r["symbol"], r["destination"]) != r["destination"]:
                raise RuntimeError("GOT slot of %s changes at %s" % (r["symbol"], hex(rec["start"])))


def generate():
    target, built = Target(), build()
    blob, offsets, records = bytearray(), {}, []
    for spec in json.loads((PACKET / "specs.json").read_text()):
        hits = [n for n in sorted(built) if all(p in n for p in spec["symbol"])]
        for text in spec["starts"]:
            va, why = int(text, 16), None
            for name in hits:
                body, rels = built[name]
                if not equal(target, va, body, rels):
                    continue
                try:
                    rows = resolve(target, va, body, rels, built)
                    break
                except RuntimeError as e:
                    why = e
            else:
                raise RuntimeError("no compiled match for %s (%s)" % (text, why))
            digest = hashlib.sha256(body).hexdigest()
            if digest not in offsets:
                offsets[digest] = len(blob)
                blob += body
            records.append(
                {
                    "id": "node115-re006-lvlserde-%x" % va,
                    "label": "%s (%s)" % (spec["label"], text),
                    "dependency": spec.get("dependency"),
                    "start": va,
                    "end": va + len(body),
                    "symbol": name,
                    "source_offset": offsets[digest],
                    "source_body_sha256": digest,
                    "raw_equal_bytes": compare(body, target.body(va), rels)["raw_equal_bytes"],
                    "relocations": rows,
                }
            )
    check_operands(records)
    doc = {"target_sha256": TARGET_SHA, "bodies_sha256": hashlib.sha256(blob).hexdigest(), "records": records}
    (PACKET / "bodies.bin").write_bytes(blob)
    (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    windows = []
    for i, rec in enumerate(records):
        w = {
            "id": rec["id"],
            "label": rec["label"],
            "component": "orderbook",
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": hashlib.sha256(target.body(rec["start"])).hexdigest(),
            "source": {
                "path": "research/work-items/RE-006-node115-orderbook-level-serde/bodies.bin",
                "encoding": "binary",
                "offset": rec["source_offset"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": "published-crate rebuild" if rec["dependency"] else "first-party rebuild",
            "boundary_basis": "Complete node #115 .text FDE, rustc 1.95.0 ThinLTO rebuild, literals compared",
            "evidence": "research/work-items/RE-006-node115-orderbook-level-serde/README.md",
            "relocations": {
                "path": "research/work-items/RE-006-node115-orderbook-level-serde/records.json",
                "pointer": ["records", i, "relocations"],
            },
        }
        if rec["dependency"]:
            w["dependency"] = rec["dependency"]
        windows.append(w)
    out = {"target": {"sha256": TARGET_SHA}, "windows": windows}
    (PACKET / "windows.json").write_text(json.dumps(out, indent=1) + "\n")


def verify(target, doc, blob):
    if doc["target_sha256"] != TARGET_SHA:
        raise RuntimeError("record target digest")
    if hashlib.sha256(blob).hexdigest() != doc["bodies_sha256"]:
        raise RuntimeError("bodies.bin digest")
    starts = [r["start"] for r in doc["records"]]
    if len(set(starts)) != len(starts):
        raise RuntimeError("duplicate window")
    for rec in doc["records"]:
        va, size = rec["start"], rec["end"] - rec["start"]
        body = blob[rec["source_offset"] : rec["source_offset"] + size]
        if hashlib.sha256(body).hexdigest() != rec["source_body_sha256"]:
            raise RuntimeError("body digest at " + hex(va))
        if not equal(target, va, body, rec["relocations"]):
            raise RuntimeError("bytes or extent differ at " + hex(va))
        if compare(body, target.body(va), rec["relocations"])["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise RuntimeError("raw-equal count at " + hex(va))
        for r in rec["relocations"]:
            dest = r["destination"]
            if target.operand(va + r["offset"]) != dest:
                raise RuntimeError("destination at " + hex(va + r["offset"]))
            want = r.get("constant", "").encode("latin1")
            if target.at(dest, len(want))[1] != want:
                raise RuntimeError("constant at " + hex(va + r["offset"]))
            if r.get("plt"):
                if not target.at(dest, 1)[0].startswith(".plt"):
                    raise RuntimeError("PLT call at " + hex(va + r["offset"]))
            elif r["kind"] == R_PLT32 and target.fde.get(dest) != dest + r["callee_bytes"]:
                raise RuntimeError("callee at " + hex(va + r["offset"]))
    check_operands(doc["records"])


def controls(target, doc, blob):
    def flip(d, b):
        b[40] ^= 1
        first = d["records"][0]
        d["bodies_sha256"] = hashlib.sha256(b).hexdigest()
        first["source_body_sha256"] = hashlib.sha256(b[: first["end"] - first["start"]]).hexdigest()

    def operand(d, test):
        return next(r for x in d["records"] for r in x["relocations"] if test(r))

    cases = {
        "flipped body byte": flip,
        "wrong target digest": lambda d, b: d.update(target_sha256="0" * 64),
        "shifted start": lambda d, b: d["records"][0].update(start=d["records"][0]["start"] + 16),
        "dropped relocation": lambda d, b: d["records"][0]["relocations"].pop(),
        "wrong constant": lambda d, b: operand(d, lambda r: "constant" in r).update(constant="wrong"),
        "wrong callee": lambda d, b: operand(d, lambda r: r["kind"] == R_PLT32 and not r.get("plt")).update(destination=starts[0]),
        "duplicate window": lambda d, b: d["records"].append(d["records"][0]),
    }
    starts = [r["start"] for r in doc["records"]]
    for name, change in cases.items():
        d, b = copy.deepcopy(doc), bytearray(blob)
        change(d, b)
        try:
            verify(target, d, bytes(b))
        except RuntimeError as e:
            print("control rejected: %s: %s" % (name, e))
        else:
            raise SystemExit("control accepted: " + name)


def main():
    ap = argparse.ArgumentParser()
    for flag in ("generate", "rebuild", "self-test"):
        ap.add_argument("--" + flag, action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    target = Target()
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    blob = (PACKET / "bodies.bin").read_bytes()
    verify(target, doc, blob)
    recs = doc["records"]
    if args.rebuild:
        built = build()
        for r in recs:
            want = blob[r["source_offset"] : r["source_offset"] + r["end"] - r["start"]]
            if built.get(r["symbol"], (None,))[0] != want:
                raise SystemExit("rebuild differs for " + r["id"])
        print("rebuild: %d bodies identical" % len(recs))
    if args.self_test:
        controls(target, doc, blob)
    for dep in (None, "vendored-crates"):
        part = [r for r in recs if r["dependency"] == dep]
        size = sum(r["end"] - r["start"] for r in part)
        raw = sum(r["raw_equal_bytes"] for r in part)
        print("%s: %d windows, %d bytes, %d raw-equal," % (dep or "orderbook", len(part), size, raw), end=" ")
        print("0 differences outside relocation fields")
    calls = [r for x in recs for r in x["relocations"] if r["kind"] == R_PLT32 and not r.get("plt")]
    same = sum(bool(c.get("callee_equal")) for c in calls)
    print("calls: %d, of which %d reach a callee this build also reproduces" % (len(calls), same))
    open_ = {(r["destination"], r["callee_bytes"]) for r in calls if not r.get("callee_equal")}
    print("callees not reproduced here: " + " ".join("%#x/%d" % c for c in sorted(open_)))


if __name__ == "__main__":
    main()
