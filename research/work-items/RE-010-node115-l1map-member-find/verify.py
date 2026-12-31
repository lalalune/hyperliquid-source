#!/usr/bin/env python3
"""Build the L1Map member-filter Map::try_fold step and compare it with node 115 0x294d600.

  verify.py                re-check the committed records against the target
  verify.py --rebuild      also rebuild the harness and require identical bodies
  verify.py --generate     rebuild and rewrite bodies.bin and records.json
  verify.py --self-test    also run the negative controls
  verify.py --import-control also build without -import-instr-limit=50 and require it to differ
  verify.py --forms          also build five other filter forms and require each to differ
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
RUSTFLAGS = "-C link-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-import-instr-limit=50"
CALLER = 0x22BCE50


def _strict_object_pairs_219_0004(pairs):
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


EXPR = "v.owners.iter().map(|(k, _)| *k).filter(|&k| v.seen.contains_key(&k)).collect()"
FORMS = [
    "v.owners.iter().map(|(k, _)| k).filter_map(|k| if v.seen.contains_key(k) { Some(*k) } else { None }).collect()",
    "v.owners.iter().map(|(k, _)| *k).filter(|k| v.seen.contains_key(k)).collect()",
    "v.owners.iter().map(|(&k, _)| k).filter(|k| v.seen.contains_key(k)).collect()",
    "v.owners.iter().map(|(k, _)| k).copied().filter(|k| v.seen.contains_key(k)).collect()",
    "v.owners.iter().map(|(k, _)| k).filter(|&&k| v.seen.contains_key(&k)).copied().collect()",
]


def build(rustflags=RUSTFLAGS, expr=None):
    with tempfile.TemporaryDirectory() as out:
        env = dict(os.environ, RUSTFLAGS=rustflags)
        if expr is not None:
            crate = Path(out) / "crate"
            crate.mkdir()
            for name in ("Cargo.toml", "Cargo.lock"):
                (crate / name).write_text((PACKET / name).read_text().replace("../RE-010", str(PACKET.parent / "RE-010")))
            src = (PACKET / "probe.rs").read_text()
            if src.count(EXPR) != 1:
                raise RuntimeError("probe expression not found")
            (crate / "probe.rs").write_text(src.replace(EXPR, expr))
        run = subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked", "--release",
                              "--target-dir", out, "--", "--emit=obj", "-Csave-temps"],
                             cwd=PACKET if expr is None else crate, env=env, capture_output=True, text=True)
        if run.returncode:
            raise RuntimeError(run.stderr[-3000:])
        found = {}
        for p in sorted((Path(out) / "release/deps").glob("l1map_member_find.l1map_member_find.*.rcgu.o")):
            for name, body, rels in functions(p):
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
                    "id": "node115-re010-l1map-member-find-%x" % va,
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
    }
    starts = [r["start"] for r in doc["records"]]
    if not any(r["section"] == ".got" for x in doc["records"] for r in x["relocations"]):
        del cases["wrong GOT slot"]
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
    for flag in ("generate", "rebuild", "self-test", "import-control", "forms"):
        ap.add_argument("--" + flag, action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    target = Target()
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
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
    if args.import_control:
        built = build(RUSTFLAGS.replace(" -Cllvm-args=-import-instr-limit=50", ""))
        sizes = sorted(len(b) for n, (b, r) in built.items() if "try_fold" in n)
        same = [n for n, (b, r) in built.items() if "try_fold" in n and equal(target, 0x294D600, b, r)]
        print("import control: with the default import limit the try_fold bodies are %s bytes; %d equal 0x294d600" % (sizes, len(same)))
        if same:
            raise SystemExit("import control unexpectedly equal")
    if args.forms:
        for expr in FORMS:
            built = build(expr=expr)
            sizes = sorted(len(b) for n, (b, r) in built.items() if "try_fold" in n)
            same = [n for n, (b, r) in built.items() if "try_fold" in n and equal(target, 0x294D600, b, r)]
            print("form %s: try_fold bodies %s bytes; %d equal 0x294d600" % (expr, sizes, len(same)))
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
