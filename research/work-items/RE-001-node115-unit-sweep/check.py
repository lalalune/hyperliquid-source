"""Rebuild committed harnesses at the codegen-unit counts of recipes.tsv and compare with node #115.

Usage: check.py --out DIR [--write] [--register]      build every recipe under DIR and compare
Without --write the builds must reproduce the committed bodies.bin and records.json.
"""
import argparse
import csv
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-009-node115-abci-config-readers")]
import harness

REL = HERE.relative_to(ROOT).as_posix()
UNITS = HERE / "units.sh"


def recipes():
    """Rows: harness directory, units, symbol token, the FDEs compared here, the other FDEs with the same body (they
    are registered by other packets), component, dependency, shard, label."""
    with (HERE / "recipes.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    for r in rows:
        r["starts"] = [int(x, 16) for x in r["starts"].split(",")]
        r["also"] = [int(x, 16) for x in r["also"].split(",") if x]
    return rows


def objects(out, manifest, units):
    target = Path(out).resolve() / ("%s-%s" % (manifest.replace("/", "_"), units))
    stamp = target / "built"
    if not stamp.exists():
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "SWEEP_UNITS": units,
               "RUSTC_WRAPPER": str(UNITS), "CARGO_TARGET_DIR": str(target)}
        run = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--manifest-path",
                              str(ROOT / manifest / "Cargo.toml")], cwd=ROOT, env=env, capture_output=True, text=True)
        # Some harnesses only declare the allocator, so their last step, the link, fails after code generation.
        harness.require(run.returncode == 0 or "linking with" in run.stderr, run.stderr[-2000:])
        # Only the objects are needed; the whole set of builds would otherwise take more than 20 GB.
        for path in target.rglob("*"):
            if path.is_file() and not path.name.endswith(".rcgu.o"):
                path.unlink()
        stamp.write_text("")
    return [p for p in sorted((target / "release/deps").glob("*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]


def twins(paths, rows):
    """Compiled functions with different names that the node keeps once: accepted when every copy of both
    names is the same set of bodies (mergeable std instances)."""
    first, out = {}, {}
    for r in rows:
        if "literal" in r or "jump_table" in r:
            continue
        lead = first.setdefault(r["node"], r["symbol"])
        if lead == r["symbol"] or r["symbol"] in out:
            continue
        names = [n.removeprefix(".text.") for n in (lead, r["symbol"])]
        bodies = [{f.body for p in paths for f in harness.functions([p], n) if f.name == n} for n in names]
        if bodies[0] and bodies[0] == bodies[1]:
            out[r["symbol"]] = lead
    return out


def by_object(fn, rows):
    """The same bindings with fields into one .data object (a tracing callsite) reduced to the object's start, so
    that references to different members of it must agree on one node address."""
    out = []
    for field, row in zip(fn.fields, rows):
        if row.get("symbol", "").startswith(".data.") and not row["symbol"].startswith(".data.rel.ro") and "node" in row:
            inside = field["addend"] + harness.end_gap(fn.body, field["offset"])
            row = dict(row, node=hex(int(row["node"], 16) - inside))
        out.append(row)
    return out


def constants(node, start, fn, rows):
    """Read each {pointer, length} constant (type names, panic locations) on both sides.
    Bodies alone cannot separate two decoders that differ only in the name they report."""
    out = []
    for field, row in zip(fn.fields, rows):
        home, sec, value, _ = fn.obj.definitions.get(
            field["symbol"], (fn.obj, field["section"], field["value"], None))
        if "literal" in row or "jump_table" in row or "slot" in row or not 0 < sec < len(home.secs):
            continue
        if not home.secs[sec]["name"].startswith(".data.rel.ro"):
            continue
        at = value + field["addend"] + harness.end_gap(fn.body, field["offset"])
        inner = [r for r in harness.fields_of(home, sec) if r["offset"] == at]
        body, va = home.read(sec), int(row["node"], 16)
        if len(inner) != 1 or len(body) < at + 16 or not isinstance(node.pointers.get(va), int):
            continue
        r, = inner
        if not home.secs[r["section"]]["name"].startswith(".rodata") or home.tables.get(r["section"]):
            continue
        begin, (size,) = r["value"] + r["addend"], struct.unpack_from("<Q", body, at + 8)
        mine = home.read(r["section"])[begin:begin + size]
        node_size, = struct.unpack("<Q", node.read(va + 8, 8))
        theirs = node.read(node.pointers[va], node_size) if node_size < 4096 else b""
        if len(body) == at + 24 and mine.endswith(b".rs"):
            where = struct.unpack_from("<II", body, at + 16) == struct.unpack("<II", node.read(va + 16, 8))
            out.append(dict(offset=field["offset"], location=mine.decode()[-60:], node=theirs.decode()[-60:],
                            same_file=mine.split(b"/")[-1] == theirs.split(b"/")[-1], same_line=where))
        else:
            # A different name is data, not code: it is kept in the record and printed, never dropped.
            out.append(dict(offset=field["offset"], text=theirs.decode("utf-8", "replace"),
                            source_text=mine.decode("utf-8", "replace"), equal=mine == theirs))
    return out


def compare(node, out, rows):
    blob, records = b"", []
    for i, row in enumerate(rows):
        paths = objects(out, row["harness"], row["units"])
        found = [fn for p in paths for fn in harness.functions([p], row["token"])]
        want = sorted(row["starts"] + row["also"])
        found = {fn.body: fn for fn in found if harness.match(node, row["starts"][0], fn)
                 and [m["start"] for m in harness.census(node, fn)] == want}
        harness.require(len(found) == 1, "%s: %d matching bodies" % (row["token"], len(found)))
        body, = found
        # Instances for several types can have the same bytes and differ only in what they call.
        same = sorted((fn for p in paths for fn in harness.functions([p], row["token"], strict=False)
                       if fn.body == body), key=lambda fn: fn.name)
        for start in want:
            if start in row["also"]:
                continue
            for fn in same:
                m = harness.match(node, start, fn)
                if m and not m["consistent"]:
                    m["merged"] = twins(paths, m["bindings"])
                    m["consistent"] = harness.consistent(by_object(fn, m["bindings"]), m["merged"])
                if m and m["consistent"]:
                    break
            harness.require(m and m["consistent"], "binding %x" % start)
            m.update(source_offset=len(blob), recipe=i, constants=constants(node, m["start"], fn, m["bindings"]))
            records.append(m)
            c = m["comparison"]
            names = sorted({k["text"] if k["equal"] else "%s (source has: %s)" % (k["text"], k["source_text"])
                            for k in m["constants"] if "text" in k})
            places = [k for k in m["constants"] if "location" in k]
            print("%#x %s units %s: %d B, %d of %d outside %d fields equal, %d raw" % (
                m["start"], row["harness"].split("work-items/")[-1], row["units"], c["bytes"],
                c["equal_non_relocation_bytes"], c["non_relocation_bytes"], len(m["relocations"]), c["raw_equal_bytes"]) + "".join(
                "; names %s" % n for n in names) + ("; %d of %d panic locations equal" % (
                    sum(k["same_file"] and k["same_line"] for k in places), len(places)) if places else ""))
        blob += fn.body
    return blob, records


def controls(node, blob, records):
    for r in records:
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        masked = {f["offset"] + k for f in r["relocations"] for k in range(4)}
        fixed = [i for i in range(len(body)) if i not in masked]
        for at in (fixed[0], fixed[len(fixed) // 2], fixed[-1]):
            bad = bytearray(body)
            bad[at] ^= 1
            if not (not harness.byte_progress.compare(
                bytes(bad), node.body(r["start"]), r["relocations"])["relocation_qualified"]):
                raise AssertionError()
    print("fixed-byte controls passed for", len(records), "functions")


def windows(rows, records):
    out = []
    for i, r in enumerate(records):
        row = rows[r["recipe"]]
        w = dict(id="node115-unit-sweep-%x" % r["start"], component=row["component"], target="node115",
                 start=r["start"], end=r["end"], label="%s (%#x)" % (row["label"], r["start"]),
                 source_kind="Rust 1.95.0 rebuild of a committed harness at %s codegen units" % row["units"],
                 boundary_basis="Complete FDE and whole rustc function section; census of all FDEs of this size",
                 target_body_sha256=r["target_body_sha256"], evidence=REL + "/records.json",
                 source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                             length=r["source_length"], body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"]))
        if row["dependency"]:
            w["dependency"] = row["dependency"]
        out.append((row["shard"], w))
    return out


def register(rows, records):
    from vaults_registry_i3925 import load, upsert_windows
    new, have = windows(rows, records), load()["windows"]
    for _, n in new:
        for w in have:
            harness.require(w["target"] != "node115" or w["id"] == n["id"] or w["end"] <= n["start"]
                            or w["start"] >= n["end"], "%s overlaps %s" % (n["id"], w["id"]))
    pins = {REL + "/" + n: harness.sha((HERE / n).read_bytes()) for n in ("bodies.bin", "records.json")}
    for shard in sorted({s for s, _ in new}):
        upsert_windows([w for s, w in new if s == shard], shard=shard, evidence=pins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    node, rows = harness.Node(), recipes()
    print("node 115", harness.SHA256)
    blob, records = compare(node, args.out, rows)
    controls(node, blob, records)
    harness.write_or_check(HERE, "bodies.bin", blob, args.write)
    harness.write_or_check(HERE, "records.json", harness.dump(dict(target_sha256=harness.SHA256, records=records)), args.write)
    if args.register:
        register(rows, records)


if __name__ == "__main__":
    main()
