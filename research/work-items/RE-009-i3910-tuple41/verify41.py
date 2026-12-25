"""Recreate both forecasts, then open #115 and the former candidate rows."""
from collections import Counter
from pathlib import Path
import json
import struct
import sys

import capstone
import numpy as np

from model41 import ENTRIES, HERE, ITEMS, SHA, View, digest, encode, load, prediction_target, refs, require, same
from replay import score
import audit41
import controls41
import format41
import solve41
import tables41


def metadata():
    oracle = ITEMS/"RE-002-node115-cargo-metadata-oracle"
    versions = ITEMS/"RE-002-i11387-typeid-version-rows"
    sys.path.insert(0, str(oracle))
    import cargo_metadata
    result = {}
    for tag, path in (("shlex", oracle/"node-units.tsv"), ("anyhow", versions/"units.tsv")):
        lines = [line for line in path.read_text().splitlines() if line.split("\t")[1] == tag]
        result[tag] = cargo_metadata.evaluate(lines)[tag]
    same(result, dict(shlex="01a9a8c4f355cbad", anyhow="4476ca55770fb53a"))
    require("compile main "+result["shlex"]+" "+result["anyhow"] in (HERE/"compile.sh").read_text(),
            "compiler settings")
    return result


def frame_records(t, predicted):
    pieces = {}
    for spec in predicted["windows"]:
        a = int(spec["start"], 16)
        fr = t.elf.frame(a)
        require(fr["lsda"] is fr["personality"] is None and not fr["sites"], "unexpected landing pad")
        same((fr["range"], fr["cfa"]), (ENTRIES[a], bytes(4)))
        model = spec["frame"]
        same((hex(fr["fde"]), hex(fr["cie_va"])), (model["fde"], model["cie"]))
        for name in ("fde", "cie", "header"):
            address = int(model[name], 16)
            raw = bytes.fromhex(model[name+"_bytes"])
            same(t.read(address, len(raw)), raw, "raw "+name)
            same(pieces.setdefault(address, raw), raw)
    same((len(pieces), sum(map(len, pieces.values()))), (29, 416))
    return pieces


def prior(t, output, old, spec):
    a, n = int(spec["start"], 16), spec["length"]
    raw = t.elf.body(a, n)
    off = spec["offset"]
    same(raw, output[off:off+n], "unmasked comparison")
    same(digest(raw), spec["sha256"])
    same((old["start"], old["end"], old["target_body_sha256"]), (a, a+n, digest(raw)))
    src = old["source"]
    previous = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+src["length"]]
    same((len(previous), digest(previous)), (n, spec["unplaced"]), "former compiler form")
    same(src["body_sha256"], digest(previous))
    key, index, field = old["relocations"]["pointer"]
    same(old["evidence"], old["relocations"]["path"])
    rec = json.loads(Path(old["evidence"]).read_bytes())[key][index]
    same((rec["start"], rec["end"], rec["id"]), (a, a+n, old["id"]))
    same((rec["body_offset"], rec["body_sha256"], rec["target_body_sha256"]),
         (src["offset"], digest(previous), digest(raw)))
    f = spec["field"]
    site = f["offset"]
    same(rec[field], [dict(offset=site, kind=f["kind"], addend=f["addend"], width=4)])
    same(int(spec["destination"], 16), a+site+4+struct.unpack_from("<i", raw, site)[0], "destination")
    changed = [j for j, (x, y) in enumerate(zip(previous, raw, strict=True)) if x != y]
    require(set(changed) <= set(range(site, site+4)), "unexplained byte")
    same(n-len(changed), rec["raw_equal_bytes"])
    return dict(id=old["id"], start=spec["start"], size=n, masks=[], equal=n, source_offset=off,
                placed_sha256=digest(raw), fixed_equal=n-4, prior_equal=n-len(changed), prior_diff=changed,
                prior_compiled_symbol=rec["compiled_symbol"], role=spec["role"], field_offset=site,
                destination=spec["destination"], field_bytes=raw[site:site+4].hex())


def holdout(v, details):
    peers = [(int(a, 16), int(p, 16)) for a, p in details["peers"]]
    words, suffixes = v.occurrences(b"Error"), format41.exclusions(v, b"Error")
    hist = Counter()
    for i, (a, p) in enumerate(peers[1:-1], 1):
        remaining = peers[:i]+peers[i+1:]
        lo, hi = peers[i-1][1], peers[i+1][1]
        choices = set(q for q in words if lo < q < hi)-suffixes.keys()
        require(p in choices, "excluded true peer")
        hist[len(choices)] += 1
        if len(choices) == 1:
            same(format41.bracket(remaining, a, words, suffixes)[0], p)
        else:
            controls41.reject(format41.bracket, remaining, a, words, suffixes)
    same((len(peers), hist[1]), (49, 10))
    return {str(i): hist[i] for i in sorted(hist)}


def verify():
    print("Python", sys.version.split()[0], "capstone", capstone.__version__, "numpy", np.__version__)
    print("metadata", metadata())
    t = prediction_target()
    same(digest(t.elf.data), SHA)
    print("Linux x86-64 node #115", SHA)
    inputs, extra = load("compiler.json"), load("extra.json")
    four, eight = load("prediction.json"), load("eight.json")
    output = (HERE/"placed.bin").read_bytes()
    for fill in (0, 0x90, 0xcc):
        v = View(t, fill)
        same(solve41.predict(v, inputs["main"]), (four, output), "initial prediction")
        same(solve41.predict(v, extra["8"]["compiler"], "extra.json"), (eight, output), "8 CGUs")
        third, data = solve41.predict(v, extra["6"]["compiler"], "extra.json")
        same(data, output, "6 CGUs")
        same([r["frame"] for r in third["windows"]], [r["frame"] for r in four["windows"]])
        print(f"redacted {fill:#04x} 4/6/8 CGUs {len(output)} bytes", digest(output))
        if fill != 0xcc:
            del v
    same([r["frame"] for r in eight["windows"]], [r["frame"] for r in four["windows"]])
    raw_tables = {}
    for label, rec in extra.items():
        raw_tables[label] = tables41.tables(v, eight, rec.get("compiler", inputs["main"]), label, rec)
    hist = holdout(v, eight["arguments"]["debug"])
    print("leave-one-out peer counts by number of choices", hist)

    # Only this stage consults original text, unwind records and post-comparison outputs.
    t = refs.Target()
    pieces = frame_records(t, eight)
    alternatives = load("alternatives.json")
    first = audit41.selected(t, four, inputs["main"], "4", alternatives)
    records = audit41.selected(t, eight, extra["8"]["compiler"], "8", alternatives)
    same((sum(map(score, first)), sum(map(score, records))), (12, 14))
    changed = [x["start"] for x, y in zip(first, records, strict=True) if score(x) != score(y)]
    same(changed, ["0x4ecdef0", "0x4ecdf00"])
    print("initial references", sum(map(score, first)), "8 CGUs", sum(map(score, records)), "gained", changed)
    windows = []
    for old, spec, row in zip(load("previous.json"), eight["windows"], records, strict=True):
        info = prior(t, output, old, spec)
        same(info["start"], row["start"])
        field, = row["fields"]
        windows.append(dict(info, reference=field["class"], referent=field["to"]))
        print(spec["start"], spec["role"], "prior", info["prior_equal"], "equal", info["equal"],
              "of", info["size"], "masks", info["masks"], spec["destination"], field["class"])
    totals = {k: sum(r[k] for r in windows) for k in ("equal", "fixed_equal", "prior_equal")}
    same((totals["equal"], totals["fixed_equal"], totals["prior_equal"], len(output)), (223, 167, 169, 223))
    summary = dict(target_sha256=SHA, windows=windows, **totals, placed_sha256=digest(output), unwind_bytes=416,
                   peer_candidates=hist, initial_references=12, references=14)
    print("text", totals, "unwind", 416, "bytes in", len(pieces), "records")
    tests = controls41.controls(t, v, inputs, extra, eight, output, pieces, records)
    print("rejected", sum(tests.values()), tests)
    return {"comparison.json": summary, "records.json": records, "initial.json": first, "controls.json": tests,
            "tables.json": raw_tables}


if __name__ == "__main__":
    for name, content in verify().items():
        if len(sys.argv) > 1:
            out = Path(sys.argv[1])
            require(out.resolve() != HERE, "separate scratch required")
            (out/name).write_bytes(encode(content))
        else:
            same((HERE/name).read_bytes(), encode(content), "saved output "+name)
    print("all checks passed")
