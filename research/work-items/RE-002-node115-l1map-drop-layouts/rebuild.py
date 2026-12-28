"""Revisit all rejected #115 nested-map drops with compiler-generated layout alternatives."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-002-node115-l1map-nested-drops"
BASE = runpy.run_path(str(PARENT / "rebuild.py"))
PAIR, PREV, NAME, only, require, sha, read_va, relocate, TREE, WAVE = (
    BASE[k] for k in ("PAIR", "PREV", "NAME", "only", "require", "sha", "read_va",
                      "relocate", "TREE", "WAVE"))
FILES = ("unlinked.bin", "placed.bin", "comparison.json")


def build(out):
    manifest = NAME["HERE"] / "Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", manifest, "--locked",
                    "--offline", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    for units in (2, 16):
        target = out / f"cg{units}"
        target.mkdir()
        options = ["--cfg", "stride32_only"] if units == 16 else []
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3",
                        "-Crelocation-model=pic", "--out-dir", target, "-Csave-temps",
                        f"-Ccodegen-units={units}", "-Coverflow-checks=off", "-Clto=thin",
                        "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                        *options, HERE.relative_to(ROOT) / "probe.rs"], cwd=ROOT, check=True)


def definitions(out):
    """Keep the two builds distinct even when symbol names agree."""
    drops, iterators = {}, {}
    for units in (2, 16):
        objects = defaultdict(list)
        for path in sorted((out / f"cg{units}").glob("probe.probe.*.rcgu.o")):
            obj = NAME["Object"](path.read_bytes())
            for sym in obj.syms:
                if sym[1] == 2 and sym[2] and sym[4]:
                    objects[sym[0].split(".llvm.")[0]].append((obj, sym))
        names = [k for k in objects if "drop_in_place" in k and "..L1Map$LT$" in k]
        require(len(names) == (20 if units == 2 else 4), "standalone and tuple drops")
        for name in sorted(names):
            obj, sym = objects[name][0]
            child = only(f["symbol"] for f in PAIR["helper_fields"](obj, sym) if f["kind"] == 4)
            require("10dying_next" in child, "tree iterator edge")
            for label, group in ((name, drops), (child, iterators)):
                key = (units, label)
                if key in group:
                    continue
                aliases = objects[label]
                obj, sym = aliases[0]
                raw = obj.symbol_bytes(sym)
                fields = PAIR["helper_fields"](obj, sym)
                for owner, alias in aliases:
                    require(alias[3] == 0 and raw == owner.symbol_bytes(alias) == owner.section(alias[2])
                            and fields == PAIR["helper_fields"](owner, alias), "whole compiler definition")
                group[key] = aliases, raw, fields
    require(len(iterators) == 12, "distinct iterator definitions")
    return drops, iterators


def witnesses(wave, body, excluded):
    """Decode outside references afresh. Exclude every proposed iterator and drop."""
    sources = {}
    for rec in wave["records"]:
        if "10dying_next" not in rec["source_symbol"]:
            continue
        a = int(rec["id"].rsplit("-", 1)[1], 16)
        if a in excluded:
            continue
        require(sha(body(a)) == rec["sha256"], "disjoint Wave 20 caller")
        sources[a] = [pos for pos, kind, add, _ in rec["fields"] if (kind, add) == (2, -4)]
    for rec in wave["witnesses"].values():
        a = rec["va"]
        if "10dying_next" in rec["symbol"] and a not in excluded:
            require(a not in sources, "separate older witness")
            sources[a] = rec["field_offsets"]
    result = {}
    for a, offsets in sorted(sources.items()):
        code = body(a)
        require(len(offsets) == 2 and all(code[i-3:i] == b"\x48\x8d\x3d" for i in offsets),
                "two RIP-relative LEAs")
        destinations = [a + i + 4 + struct.unpack_from("<i", code, i)[0] for i in offsets]
        result[a] = dict(offsets=offsets, locations=destinations, sha256=sha(code))
    return result


def resolve(definition, anchors, locations, image, links):
    aliases, _, fields = definition
    obj, sym = aliases[0]
    result = []
    for f, (_, _, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
        if f["kind"] == 9:
            slot = only(v for k, v in anchors["got"].items() if k in f["symbol"])
            item = dict(f, destination=slot["slot"], target=slot["destination"])
        elif f["kind"] == 2:
            metadata, path = TREE["data_payload"](obj, ref)
            require(path.endswith(b"/btree/navigate.rs"), "iterator panic source")
            v = only(v for v in locations if read_va(image, v+8, 16) == metadata[8:])
            require(read_va(image, links[v], len(path)) == path, "iterator panic filename")
            item = dict(f, destination=v, metadata=metadata[8:].hex(), path=path.decode())
        else:
            require(f["kind"] == 4, "direct call")
            item = dict(f)
        result.append(item)
    return result


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    prior = json.loads((PARENT / "comparison.json").read_bytes())
    wave = json.loads((WAVE / "linked-comparison.json").read_bytes())
    require(sha(image) == PREV["DIGEST"] == prior["target_sha256"] == wave["target_sha256"],
            "node #115 and both previous comparisons")
    originals = (PARENT / "unlinked.bin").read_bytes()
    predictions = (PARENT / "placed.bin").read_bytes()
    sections = {s["name"]: s for s in PREV["sections"](image)}
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    _, _, anchors = PAIR["ENTRIES"]["anchors"](image, frames, links, sections)

    def body(a):
        return read_va(image, a, frames[a]["end"] - a)

    drops, iters = definitions(out)
    # Locate candidates across all .text FDEs by the iterator's non-relocation bytes.
    index = BASE["candidates"](iters, frames, body)
    pool = {a for group in index.values() for a in group}
    cohort = {q["start"] for q in prior["rejected"]}
    require(len(cohort) == len(prior["rejected"]) == 168 and not cohort & pool, "original failures")
    outside = witnesses(wave, body, cohort | pool)
    valid = defaultdict(list)
    unplaced, iterators, records = [], [], []
    original, placed = bytearray(), bytearray()
    controls = 0

    def check(a, key, definition, fields, linked):
        nonlocal controls
        aliases, raw, _ = definition
        actual = body(a)
        require(actual == linked, "full body")
        profiles = [PAIR["profile"](image, frames[a], obj, sym, links) for obj, sym in aliases]
        for i, f in enumerate(fields):
            pos = f["offset"]
            require(raw[pos:pos+4] == bytes(4), "blank source operand")
            altered = fields.copy()
            altered[i] = dict(f, destination=f["destination"] + 1)
            require(relocate(raw, a, altered) != actual, "operand control")
            controls += 1
        require(bytes([linked[0] ^ 1])+linked[1:] != actual
                and linked != read_va(image, a+1, len(raw)), "opcode and boundary controls")
        item = dict(start=a, end=a+len(raw), units=key[0], symbol=key[1], fields=fields,
                    source_offset=len(original), compiler_sha256=sha(raw),
                    source_body_sha256=sha(linked), target_sha256=sha(actual),
                    before_equal=sum(x == y for x, y in zip(raw, actual, strict=True)),
                    unwind=profiles[0], other_definitions=profiles[1:])
        original.extend(raw)
        placed.extend(linked)
        return item

    used = set()
    for key, starts in sorted(index.items()):
        for a in starts:
            neighbors = [v for v in outside if abs(a - v) < 65536]
            if len(neighbors) < 2:
                unplaced.append(dict(start=a, units=key[0], symbol=key[1], neighbors=neighbors))
                continue
            locations = only({tuple(outside[v]["locations"]) for v in neighbors})
            fields = resolve(iters[key], anchors, locations, image, links)
            require([f["destination"] for f in fields if f["kind"] == 2] == list(locations),
                    "source order and both independent locations")
            linked = relocate(iters[key][1], a, fields)
            item = check(a, key, iters[key], fields, linked)
            item["witnesses"] = neighbors
            iterators.append(item)
            valid[key].append(a)
            used.update(neighbors)
    require((len(pool), len(iterators), len(unplaced)) == (34, 28, 6), "iterator census")
    print("Iterator definitions", len(iters), "candidates", len(pool),
          "placed", len(iterators), "without two witnesses", len(unplaced), flush=True)

    # Build the complete alternatives from source edges and verified iterator
    # definitions. No operand from a measured drop enters this table.
    alternatives = defaultdict(list)
    for key, definition in sorted(drops.items()):
        _, raw, _ = definition
        fields = resolve(definition, anchors, (), image, links)
        call = only(f for f in fields if f["kind"] == 4)
        for dest in valid[key[0], call["symbol"]]:
            fixed = [dict(f, destination=dest) if f is call else f for f in fields]
            alternatives[raw].append((key, fixed, dest))

    for old in sorted(prior["rejected"], key=lambda r: r["start"]):
        a, pos = old["start"], old["source_offset"]
        n = old["end"] - a
        raw = originals[pos:pos+n]
        failed = predictions[pos:pos+n]
        require(sha(raw) == old["compiler_sha256"] and sha(failed) == old["source_body_sha256"],
                "archived compiler input and previous prediction")
        trials = [(key, fields, dest, relocate(drops[key][1], a, fields))
                  for key, fields, dest in alternatives[raw]]
        actual = body(a)
        require(sha(actual) == old["target_sha256"] and
                [i for i in range(n) if actual[i] != failed[i]] == old["differences"] and failed != actual,
                "original negative")
        key, fields, dest, linked = only(t for t in trials if t[3] == actual)
        item = check(a, key, drops[key], fields, linked)
        item["alternatives"] = [dict(units=k[0], symbol=k[1], iterator=v, sha256=sha(code),
                                     differences=[i for i in range(n) if code[i] != actual[i]])
                                for k, _, v, code in trials]
        records.append(item)
    require(len(records) == 168 and sum(len(r["alternatives"]) for r in records) == 1208,
            "complete search of prior failures")
    print("Drops", len(records), "bytes", sum(q["end"]-q["start"] for q in records),
          "trials", sum(len(q["alternatives"]) for q in records), "operand controls", controls)
    inputs = (HERE / "probe.rs", PAIR["L1"], NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml",
              PARENT / "comparison.json", PARENT / "unlinked.bin", PARENT / "placed.bin",
              PARENT / "rebuild.py", WAVE / "linked-comparison.json")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  witnesses={str(v): outside[v] for v in sorted(used)}, unplaced=unplaced,
                  iterators=iterators, records=records, operand_controls=controls)
    (out / "unlinked.bin").write_bytes(original)
    (out / "placed.bin").write_bytes(placed)
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    run(dest)
    for filename in FILES:
        require((dest / filename).read_bytes() == (HERE / filename).read_bytes(), filename)
    print("Compiler archives and comparison report reproduced")
