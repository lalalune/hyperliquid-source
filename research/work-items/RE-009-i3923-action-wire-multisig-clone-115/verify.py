#!/usr/bin/env python3
"""Build derived Clone impls of the action model (direct calls) and compare every instance with node 115.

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
CRATE = "msc"
PLT = (".plt", ".plt.sec", ".plt.got")
PLT_SYMBOLS = ("_Unwind_Resume",)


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
        env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=out, CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib"]
        cmd += ["--manifest-path", str(PACKET / "harness/Cargo.toml"), "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]
        run = subprocess.run(cmd, env=env, cwd=str(ROOT), capture_output=True, text=True)
        if run.returncode:
            raise RuntimeError(run.stderr[-3000:])
        found = {}
        for p in sorted(Path(out, "release/deps").glob(CRATE + ".*.rcgu.o")):
            if not p.name.endswith(".rcgu.o.rcgu.o"):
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
        if r["kind"] == R_PLT32 and sec in PLT and r["symbol"] in PLT_SYMBOLS:
            row["plt"] = True
        elif r["kind"] == R_PLT32:
            if dest not in target.fde:
                raise RuntimeError("%s calls %s, not a function start" % (hex(va), hex(dest)))
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                row["callee_equal"] = equal(target, dest, *built[r["symbol"]])
        elif r["const"] and sec == ".rodata" and not any(r["const"][:8]) and jump_table(target, dest, va):
            row["jump_table_entries"] = jump_table(target, dest, va)
        elif r["const"]:
            if sec != ".rodata" or target.at(dest, len(r["const"]))[1] != r["const"]:
                raise RuntimeError("%s+%d: constant %r differs" % (hex(va), r["offset"], r["const"]))
            row["constant"] = r["const"].decode("latin1")
        elif sec not in (".got", ".data.rel.ro"):
            raise RuntimeError("%s+%d: operand reaches %s" % (hex(va), r["offset"], sec))
        out.append(row)
    return out


def jump_table(target, table, va):
    """Number of leading 4-byte table-relative entries at table that land inside the FDE starting at va."""
    end, n = target.fde[va], 0
    while True:
        entry = target.at(table + 4 * n, 4)[1]
        if len(entry) < 4 or not va <= table + struct.unpack("<i", entry)[0] < end:
            return n
        n += 1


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
                    "id": "node115-i3923-action-clone-direct-%x" % va,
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
            if "jump_table_entries" in r and jump_table(target, dest, va) != r["jump_table_entries"]:
                raise RuntimeError("jump table at " + hex(va + r["offset"]))
            want = r.get("constant", "").encode("latin1")
            if target.at(dest, len(want))[1] != want:
                raise RuntimeError("constant at " + hex(va + r["offset"]))
            if r.get("plt"):
                if target.at(dest, 1)[0] not in PLT or r["symbol"] not in PLT_SYMBOLS:
                    raise RuntimeError("plt call at " + hex(va + r["offset"]))
            elif r["kind"] == R_PLT32 and target.fde.get(dest) != dest + r["callee_bytes"]:
                raise RuntimeError("callee at " + hex(va + r["offset"]))
    check_operands(doc["records"])


def controls(target, doc, blob):
    def flip(d, b):
        first = d["records"][0]
        masked = {r["offset"] + i for r in first["relocations"] for i in range(r["width"])}
        b[first["source_offset"] + next(i for i in range(40, 400) if i not in masked)] ^= 1
        d["bodies_sha256"] = hashlib.sha256(b).hexdigest()
        first["source_body_sha256"] = hashlib.sha256(b[: first["end"] - first["start"]]).hexdigest()

    def operand(d, test):
        return next(r for x in d["records"] for r in x["relocations"] if test(r))

    cases = {
        "flipped body byte": flip,
        "wrong target digest": lambda d, b: d.update(target_sha256="0" * 64),
        "shifted start": lambda d, b: d["records"][0].update(start=d["records"][0]["start"] + 16),
        "dropped relocation": lambda d, b: d["records"][0]["relocations"].pop(),
        "wrong GOT slot": lambda d, b: operand(d, lambda r: r["section"] == ".got").update(destination=0),
        "PLT call renamed": lambda d, b: operand(d, lambda r: r.get("plt")).update(symbol="other"),
        "wrong callee": lambda d, b: operand(d, lambda r: r["kind"] == R_PLT32).update(destination=starts[0]),
        "duplicate window": lambda d, b: d["records"].append(d["records"][0]),
        "jump table size": lambda d, b: operand(d, lambda r: "jump_table_entries" in r).update(jump_table_entries=3),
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
    for dep in (None,):
        part = [r for r in recs if r["dependency"] == dep]
        size = sum(r["end"] - r["start"] for r in part)
        raw = sum(r["raw_equal_bytes"] for r in part)
        print("%s: %d windows, %d bytes, %d raw-equal," % (dep or "action-wire", len(part), size, raw), end=" ")
        print("0 differences outside relocation fields")
    calls = [r for x in recs for r in x["relocations"] if r["kind"] == R_PLT32 and not r.get("plt")]
    same = sum(bool(c.get("callee_equal")) for c in calls)
    print("calls: %d, of which %d reach a callee this build also reproduces" % (len(calls), same))
    open_ = {(r["destination"], r["callee_bytes"]) for r in calls if not r.get("callee_equal")}
    print("callees not reproduced here: " + " ".join("%#x/%d" % c for c in sorted(open_)))


if __name__ == "__main__":
    main()
