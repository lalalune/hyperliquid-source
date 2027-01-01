"""Bind external zmij writes without reading a Wave 20 JSON caller during placement."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
CALLERS = HERE.parent / "RE-002-node115-serde-json-callers-link"
WRITER = HERE.parent / "RE-002-node115-zmij-source-link"
C = runpy.run_path(str(CALLERS / "rebuild.py"))
S, P, digest, require, read = (C[k] for k in ("S", "P", "digest", "require", "read"))


def compare(args):
    p = S["Placement"](args.deps)
    p.rows, sources, _ = P["cohort"](p, args)
    p.locations = P["locations"](p)
    sites = C["verify_reader"](p)
    P["reader_location"](args.cache)
    prev = (CALLERS / "partial-comparison.json").read_bytes()
    require(digest(prev) == "ddbf88a90adb9fcfde3b46a03751a09499a9d70360357f545fa9f707bac61769", "partial")
    old = {r["id"]: r for r in json.loads(prev)["records"]}
    raw = (WRITER / "linked-comparison.json").read_bytes()
    require(digest(raw) == "0e59c1b149e8d8929ec70874ec09db0b29df3ead10898edc39b63396fd642669", "writer archive")
    writer = json.loads(raw)
    require(writer["target_sha256"] == S["TARGET"], "writer target")
    code = (WRITER / "linked-code.bin").read_bytes()
    require(digest(code) == writer["code_sha256"], "writer bytes")
    text = p.text
    p.text = C["HeldText"](text, p.rows)
    syms, _ = P["T"]["objects"](sorted(args.deps.glob("hl_node115_sjb_bin-*.zmij-*rcgu.o")))
    p.symbols.update(syms)
    plans = C["furnish"](p, sources)
    plan_hash, full = C["build_predictions"](p.rows, sources, plans)
    selected = {}
    for v, row in sorted(p.rows.items()):
        uid = row["id"]
        if uid not in full or uid not in old:
            continue
        fields, missing = plans[v]
        added = [f for f in fields if "zmij" in f["name"]]
        if not added:
            continue
        f, = added
        require(not missing and f["basis"] == "direct" and f["role"] == "got", "direct field")
        require("write_to_zmij_buffer" in f["name"] and "f64" in f["name"], "source type")
        addr = p.got[f["destination"]]
        method, = [r for r in writer["records"] if r["start"] == addr]
        n = method["end"] - addr
        start = method["offset"]
        require(p.frames[addr] == addr + n and n == 945, "writer extent")
        require(method["unlinked_sha256"] == "9557ae00770e20774bff93dfdbd14e8edd3258f5c5cd10371cbefa5c912edd97",
                "compiled method")
        require(read(p.text, addr, n) == code[start:start+n] and digest(code[start:start+n]) == method["sha256"],
                "writer placement")
        require(len(old[uid]["unresolved"]) == 1 and old[uid]["unresolved"][0][0] == f["offset"],
                "single outstanding field")
        require([x for x in fields if x != f] == old[uid]["fields"], "preserve old placements")
        selected[v] = fields, missing
    require(len(selected) == 8, "new complete callers")
    inputs = dict(baseline_sha256=P["REGISTRY"], lock=P["LOCK"], census_sha256=P["WINDOWS"],
                  reader_sources=P["CRATES"], releases_sha256=sites, plan_sha256=plan_hash,
                  previous_sha256=digest(prev), writer_sha256=digest(raw))
    p.text = text
    products = P["score"](p, sources, selected, [], inputs)
    records = json.loads(products["linked-comparison.json"])["records"]
    require(len(records) == len(selected) and not products["partial-code.bin"], "complete prediction")
    for r in records:
        start, size = r["offset"], r["length"]
        require(products["linked-code.bin"][start:start+size] == full[r["id"]], "frozen prediction")
        v = int(r["id"].rsplit("-", 1)[-1], 16)
        require(p.frames[v] == v + size, "caller FDE")
        for delta in (-1, 1):
            require(read(text, v + delta, size) != full[r["id"]], "shifted extent")
    print("Held out", len(plans), "callers, plan", plan_hash)
    print(len(records), "complete", len(products["linked-code.bin"]), "bytes")
    print(json.loads(products["partial-comparison.json"])["all_placed_roles"])
    return {k: v for k, v in products.items() if k.startswith("linked-")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--census", type=Path, default=P["CENSUS"])
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cargo/registry/cache")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
