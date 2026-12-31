#!/usr/bin/env python3
"""Build the dex holdings Vec::from_iter (filter_map over the dexes) and compare it with node 115 0x235b080.

  verify.py                re-check the committed records against the target
  verify.py --rebuild      also rebuild the harness and require identical bodies
  verify.py --generate     rebuild and rewrite bodies.bin and records.json
  verify.py --self-test    also run the negative controls
  verify.py --forms        also build the negative source forms in FORMS and require each to differ
"""
import argparse
import copy
import hashlib
import json
import os
import shutil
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
RUSTFLAGS = "-C save-temps"
CALLER = 0x24E57B0
STARTS = (0x235B080,)
PICK = "spec_from_iter_nested"


def _strict_object_pairs_224_0234(pairs):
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

    def relative(self):
        """R_X86_64_RELATIVE fixups of .rela.dyn: slot -> value."""
        if not hasattr(self, "_rel"):
            self._rel = {}
            for sec in sections(self.data):
                if sec["name"] == ".rela.dyn":
                    for o in range(sec["offset"], sec["offset"] + sec["size"], 24):
                        off, info, add = struct.unpack_from("<QQq", self.data, o)
                        if info & 0xFFFFFFFF == 8:
                            self._rel[off] = add
        return self._rel

    def location(self, va):
        """A core::panic::Location in .data.rel.ro: (file, line, column)."""
        cell = self.at(va, 24)[1]
        size, line, column = struct.unpack_from("<QII", cell, 8)
        text = self.relative().get(va)
        if text is None or any(cell[:8]):
            return None
        return dict(file=self.at(text, size)[1].decode("latin1"), line=line, column=column)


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
                const = loc = None
                if 0 < sym[3] < count and text(secs[names][4], secs[sym[3]][0]).startswith(".rodata"):
                    d = secs[sym[3]]
                    const = b[d[4] + sym[4] + add + 4 : d[4] + d[5]]
                if 0 < sym[3] < count and text(secs[names][4], secs[sym[3]][0]).startswith(".data.rel.ro"):
                    # A panic Location: {&str file, u32 line, u32 column}; the file pointer is relocated.
                    d, at = secs[sym[3]], sym[4] + add + 4
                    size, line, column = struct.unpack_from("<QII", b, d[4] + at + 8)
                    r = relas[sym[3]]
                    for o in range(r[4], r[4] + r[5], 24):
                        roff, rinfo, radd = struct.unpack_from("<QQq", b, o)
                        if roff == at:
                            ts = syms[rinfo >> 32]
                            sd = secs[ts[3]]
                            try:
                                fname = b[sd[4] + ts[4] + radd : sd[4] + ts[4] + radd + size].decode()
                            except UnicodeDecodeError:
                                continue  # not a panic Location (a vtable or other table)
                            loc = dict(file=fname, line=line, column=column)
                rels.append((off, info & 0xFFFFFFFF, add, name, (const, loc)))
        for y in syms:
            if y[3] == i and y[1] & 15 == 2 and y[5]:
                lo, hi = y[4], y[4] + y[5]
                yield text(strs, y[0]), b[s[4] + lo : s[4] + hi], [
                    {"offset": o - lo, "width": 8 if t == R_64 else 4, "kind": t, "addend": a, "symbol": n,
                     "const": c[0], "loc": c[1]}
                    for o, t, a, n, c in rels
                    if lo <= o < hi
                ]


# Source forms that must NOT reproduce the target: (description, old text, new text).
_SCAN = (PACKET / "harness/l1/src/scan.rs").read_text()
_BODY = _SCAN[_SCAN.index("    dexes\n        .iter()"):_SCAN.index("        .collect()\n}") + 19]
FORMS = [
    ("closure as a call of the free function holding_2a91740", _BODY,
     '    let captured = Captured { kind, user };\n    dexes.iter().filter_map(move |dex| holding_2a91740(&&captured, dex)).collect()\n'),
]


def locations(path):
    """Named 24-byte panic Locations defined in one object file: symbol -> (file, line, column)."""
    b = path.read_bytes()
    shoff = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(count)]

    def text(base, off):
        return b[base + off : b.index(0, base + off)].decode()

    tab = next(s for s in secs if s[1] == 2)
    strs = secs[tab[6]][4]
    syms = [struct.unpack_from("<IBBHQQ", b, tab[4] + 24 * i) for i in range(tab[5] // 24)]
    relas = {s[7]: s for s in secs if s[1] == 4}
    out = {}
    for y in syms:
        if not (0 < y[3] < count) or y[5] != 24 or not y[0] or y[3] not in relas:
            continue
        if not text(secs[names][4], secs[y[3]][0]).startswith(".data.rel.ro"):
            continue
        d, r = secs[y[3]], relas[y[3]]
        flen, line, column = struct.unpack_from("<QII", b, d[4] + y[4] + 8)
        for o in range(r[4], r[4] + r[5], 24):
            roff, rinfo, radd = struct.unpack_from("<QQq", b, o)
            if roff == y[4]:
                ts = syms[rinfo >> 32]
                sd = secs[ts[3]]
                fname = b[sd[4] + ts[4] + radd : sd[4] + ts[4] + radd + flen]
                try:
                    out[text(strs, y[0])] = dict(file=fname.decode(), line=line, column=column)
                except UnicodeDecodeError:
                    pass
    return out


def build(rustflags=RUSTFLAGS, form=None):
    harness = PACKET / "harness"
    with tempfile.TemporaryDirectory() as out:
        env = dict(os.environ, RUSTFLAGS=rustflags, CARGO_INCREMENTAL="0")
        if form is not None:
            work = Path(out) / "harness"
            shutil.copytree(harness, work)
            manifest = work / "Cargo.toml"
            manifest.write_text(manifest.read_text().replace("../../../../src/", str(ROOT / "src") + "/"))
            scan = work / "l1/src/scan.rs"
            text = scan.read_text()
            if text.count(form[1]) != 1:
                raise RuntimeError("form text not found: " + form[0])
            scan.write_text(text.replace(form[1], form[2]))
            harness = work
        run = subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--offline", "--locked", "--release",
                              "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(Path(out) / "t"),
                              "--manifest-path", str(harness / "Cargo.toml")],
                             env=env, capture_output=True, text=True)
        if run.returncode:
            raise RuntimeError(run.stderr[-3000:])
        objs = sorted((Path(out) / "t/x86_64-unknown-linux-gnu/release/deps").glob("hl_holding_collect_bin-*.rcgu.o"))
        found, locs = {}, {}
        for p in objs:
            locs.update(locations(p))
        for p in objs:
            for name, body, rels in functions(p):
                for r in rels:
                    if r["loc"] is None and r["symbol"] in locs:
                        r["loc"] = locs[r["symbol"]]
                found.setdefault(name, (body, rels))
        return found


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
        if r["kind"] == R_PLT32 and sec == ".plt":
            row["plt"] = True
        elif r["kind"] == R_PLT32:
            if dest not in target.fde:
                raise RuntimeError("%s calls %s, not a function start" % (hex(va), hex(dest)))
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                row["callee_equal"] = equal(target, dest, *built[r["symbol"]])
        elif r.get("loc"):
            if sec != ".data.rel.ro" or target.location(dest) != r["loc"]:
                raise RuntimeError("%s+%d: location %r differs" % (hex(va), r["offset"], r["loc"]))
            row["location"] = r["loc"]
        elif r["const"]:
            if sec != ".rodata" or target.at(dest, len(r["const"]))[1] != r["const"]:
                raise RuntimeError("%s+%d: constant %r differs" % (hex(va), r["offset"], r["const"]))
            row["constant"] = r["const"].decode("latin1")
        elif sec == ".got":
            row["got_value"] = target.relative().get(dest)
            if row["got_value"] not in target.fde:
                raise RuntimeError("%s+%d: GOT slot %#x does not hold a function start" % (hex(va), r["offset"], dest))
        else:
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
                    "id": "node115-re010-holding-collect-%x" % va,
                    "label": "%s (%s)" % (spec["label"], text),
                    "component": spec["component"],
                    "dependency": spec["dependency"],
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
            if "location" in r and target.location(dest) != r["location"]:
                raise RuntimeError("location at " + hex(va + r["offset"]))
            if "got_value" in r and target.relative().get(dest) != r["got_value"]:
                raise RuntimeError("GOT value at " + hex(va + r["offset"]))
            want = r.get("constant", "").encode("latin1")
            if target.at(dest, len(want))[1] != want:
                raise RuntimeError("constant at " + hex(va + r["offset"]))
            if r["kind"] == R_PLT32 and "plt" in r:
                if target.at(dest, 1)[0] != ".plt":
                    raise RuntimeError("plt slot at " + hex(va + r["offset"]))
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
        "dropped relocation": lambda d, b: next(x for x in d["records"] if x["relocations"])["relocations"].pop(),
        "wrong GOT slot": lambda d, b: operand(d, lambda r: r["section"] == ".got").update(destination=CALLER),
        "wrong callee": lambda d, b: operand(d, lambda r: r["kind"] == R_PLT32).update(destination=starts[0]),
        "duplicate window": lambda d, b: d["records"].append(d["records"][0]),
        "wrong location line": lambda d, b: operand(d, lambda r: "location" in r)["location"].update(line=7),
    }
    starts = [r["start"] for r in doc["records"]]
    if not any(r["section"] == ".got" for x in doc["records"] for r in x["relocations"]):
        del cases["wrong GOT slot"]
    if not any("location" in r for x in doc["records"] for r in x["relocations"]):
        del cases["wrong location line"]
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
    for flag in ("generate", "rebuild", "self-test", "forms"):
        ap.add_argument("--" + flag, action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    target = Target()
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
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
    if args.forms:
        for form in FORMS:
            built = build(form=form)
            sizes = sorted(len(b) for n, (b, r) in built.items() if PICK in n)
            same = [n for n, (b, r) in built.items() if PICK in n and any(equal(target, v, b, r) for v in STARTS)]
            print("form %s: from_iter bodies %s bytes; %d equal" % (form[0], sizes, len(same)))
            if same:
                raise SystemExit("form unexpectedly equal")
    size = sum(r["end"] - r["start"] for r in recs)
    raw = sum(r["raw_equal_bytes"] for r in recs)
    print("%d windows, %d bytes, %d raw-equal," % (len(recs), size, raw), end=" ")
    print("0 differences outside relocation fields")
    calls = [r for x in recs for r in x["relocations"] if r["kind"] == R_PLT32 and "plt" not in r]
    same = sum(bool(c.get("callee_equal")) for c in calls)
    print("calls: %d, of which %d reach a callee this build also reproduces" % (len(calls), same))
    open_ = {(r["destination"], r["callee_bytes"]) for r in calls if not r.get("callee_equal")}
    print("callees not reproduced here: " + " ".join("%#x/%d" % c for c in sorted(open_)))


if __name__ == "__main__":
    main()
