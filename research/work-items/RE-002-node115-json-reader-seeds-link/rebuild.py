"""Link the ten remaining Wave 13 JSON parser and key/element reader bodies for node #115."""
import argparse
import itertools
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE.parent / "RE-002-node115-json-map-value-seeds-link/rebuild.py"))
TARGET, digest, require, relocations, link, score, prepare = [M[k] for k in
    ("TARGET", "digest", "require", "relocations", "link", "score", "prepare")]
CENSUS = "RE-002-node115-rmp-serde-json-monomorph-census"
LOCK = "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811"
STARTS = (0x1d75340, 0x1db9650, 0x1db9760, 0x1db97d0, 0x1db98e0, 0x1db99f0,
          0x1dc1b20, 0x3f48280, 0x3f48530, 0x3f70400)


def generate(base, directory, image):
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    inputs = {}

    def archive(path, expected):
        raw = path.read_bytes()
        require(digest(raw) == expected, "prior "+path.name)
        inputs[str(path.relative_to(base))] = expected
        return raw

    records = json.loads(archive(base / CENSUS / "census.json",
        "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987"))["windows"]
    original = archive(base / CENSUS / "bodies.bin",
        "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67")
    items = {w["start"]: w for w in records if w["start"] in STARTS and w["crate"] == "serde_json"}
    require(len(items) == len(STARTS), "Wave 13 readers")
    peer = base / "RE-002-i3929-vendor-peer-relocations"
    report = json.loads(archive(peer / "comparison.json",
        "92a0a62f73a7d37223c2b43ebefc835de1ad0582d0196328566a76d518793fae"))
    require(report["target_sha256"] == TARGET, "prior experiments")
    previous = {w["start"]: w for w in report["records"] if w["start"] in items}
    require(len(previous) == 6, "six prior partials")
    trial_archive = archive(peer / "rejected.bin", report["rejected_sha256"])
    partial_archive = archive(peer / "placed.bin", report["placed_sha256"])
    external = json.loads(archive(base / "RE-002-node115-thinlto-external-slots-link/bindings.json",
        "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    slots = {(kind, label): dest for kind, label, dest in external["bindings"]}
    frames, links, body, anchors = prepare(base, image, prior, archive, items)
    lookahead = {n: sorted(v for v, row in anchors.items() if row["length"] == n) for n in (355, 303)}

    hashes = {}
    def unit(crate, index):
        file, = directory.glob(f"hl_node115_rmp_json_bin-*.{crate}-*-cgu.{index:02d}.rcgu.o.rcgu.o")
        raw = file.read_bytes()
        hashes[file.name] = digest(raw)
        return prior["NAME"]["Object"](raw)

    library = "hl_node115_rmp_json_lib"
    reader = unit(library, 2)
    candidates = {}
    witnesses = {}
    for name, obj, sid, suffix in (("u8", reader, 33, "$u20$u8$GT$11deserialize"),
                                   ("tag", unit(library, 6), 124, "DeserializeSeed$GT$11deserialize"),
                                   ("error", unit("serde_json", 3), 17, "Error$GT$12invalid_type")):
        func, = [s for s in obj.syms if s[1] == 2 and s[2] == sid and suffix in s[0]]
        fields = relocations(obj, func)
        template = obj.symbol_bytes(func)
        hits = []
        for t, frame in frames.items():
            if t in items or frame["end"]-t != len(template):
                continue
            probe = bytearray(body(t))
            for j, k, a, label in fields:
                require(template[j:j+4] == bytes(4) and k in (2, 4, 9), "typed helper reference")
                probe[j:j+4] = bytes(4)
            if probe == template:
                hits.append(t)
        witnesses[name] = dict(symbol=func[0], section=sid, length=len(template),
                               fields=fields, candidates=sorted(hits), sha256=digest(template))
        candidates[name] = sorted(hits)

    def indirect(name, pos, suffix):
        rel, = [f for f in witnesses[name]["fields"] if f[0] == pos]
        require(rel[1:3] == (9, -4) and suffix in rel[3], "indirect role")
        values = {v+pos+4+struct.unpack_from("<i", body(v), pos)[0] for v in candidates[name]}
        slot, = values
        require(links[slot] in frames, "slot resolves to FDE")
        return slot

    parse = indirect("tag", 59, "9parse_str")
    invalid = indirect("u8", 325, "12invalid_type")
    require(links[invalid] in candidates["error"], "independent invalid_type shape")
    from elf_index import sections
    regions = {r["name"]: r for r in sections(image)}
    ro, relro = (regions[k] for k in (".rodata", ".data.rel.ro"))
    def inside(part, address, length):
        return part["address"] <= address and address+length <= part["address"]+part["size"]

    def at(addr, n):
        require(inside(ro, addr, n) or inside(relro, addr, n), "immutable data range")
        return prior["read_va"](image, addr, n)

    compiler = unit(library, 1)
    fmts = [s for s in compiler.syms if s[1] == 2 and s[2] == 2489 and "Expected$GT$3fmt" in s[0]]
    model, = {compiler.symbol_bytes(s) for s in fmts}
    fmt = fmts[0]
    field, = relocations(compiler, fmt)
    require(len(model) == 25 and field[:3] == (14, 2, -4), "Expected formatter role")
    tables = {}
    locations = []
    for slot, t in sorted(links.items()):
        if inside(relro, slot, 24) and inside(ro, t, 1):
            n, line, col = struct.unpack("<QII", at(slot+8, 16))
            if ((line, col) == (570, 9) and 0 < n <= 256 and inside(ro, t, n)
                    and at(t, n).endswith(b"/serde_json/src/read.rs")):
                locations.append(slot)
        if (t not in frames or t in items or frames[t]["end"]-t != 25 or
                not inside(relro, slot-24, 32) or at(slot-24, 24) != struct.pack("<3Q", 0, 0, 1)):
            continue
        code = body(t)
        if code[:14] != model[:14] or code[18] != model[18] or code[23:] != model[23:]:
            continue
        addr = t+18+struct.unpack_from("<i", code, 14)[0]
        n, = struct.unpack_from("<I", code, 19)
        if 0 < n <= 1024 and inside(ro, addr, n):
            tables[slot-24] = (t, addr, n)

    callers, choices = {}, {}
    for v, w in sorted(items.items()):
        func, = [s for s in reader.syms if s[1] == 2 and s[0] == w["source_symbol"] and s[2]]
        raw = reader.symbol_bytes(func)
        off = w["source_body_offset"]
        require(raw == original[off:off+len(raw)], "Wave 13 input")
        callers[v] = w, reader, func
        fields = relocations(reader, func)
        if len(raw) == 104:
            pool = itertools.product(lookahead[355], candidates["tag"])
        elif len(raw) == 102:
            pool = itertools.product(lookahead[303], candidates["u8"])
        elif len(raw) == 112:
            pool = itertools.product(tables, [invalid])
        else:
            require(len(raw) == 265 and len(fields) == 8, "key loop")
            def slot(i):
                j, k, a, label = fields[i]
                return slots[k, label]
            pool = itertools.product(lookahead[355], [parse], [slot(2)], [slot(3)], [slot(4)],
                                     locations, [slot(6)], [slot(7)])
        choices[v] = sorted(pool)

    proof = dict(inputs=inputs, lock=LOCK, objects=hashes, lookahead=lookahead, helpers=witnesses,
                 formatter=fmt[0], formatter_sha256=digest(model), tables=tables, locations=locations,
                 indirect=dict(parse=parse, invalid=invalid), prior={})
    results = score(prior, image, frames, links, callers, choices, proof)
    output = json.loads(results["linked-comparison.json"])
    details = output["placement_evidence"]["prior"]
    for row in output["records"]:
        v, n, off = row["start"], row["length"], row["offset"]
        raw = results["source-code.bin"][off:off+n]
        body_bytes = results["linked-code.bin"][off:off+n]
        if v not in previous:
            details[v] = dict(sha256=digest(raw), prior_equal=row["before_raw_equal_bytes"], solved=[])
            continue
        r = previous[v]
        trial = link(v, raw, row["fields"], r["destinations"])
        i = r["rejected_offset"]
        require(trial == trial_archive[i:i+n] and digest(trial) == r["trial_sha256"] and
                r["id"] == row["id"] and digest(raw) == r["unlinked_sha256"], "previous trial")
        gaps = {x["offset"] for x in r["relocations"]}
        accepted = []
        partial = bytearray(trial)
        for (j, k, a, label), addr, old in zip(row["fields"], row["bindings"], r["destinations"], strict=True):
            if j in gaps:
                partial[j:j+4] = bytes(4)
            else:
                require(addr == old, "retained operand")
                accepted.append(j)
        i = r["source_offset"]
        require(partial == partial_archive[i:i+n] and digest(partial) == r["source_body_sha256"] and
                r["raw_equal_bytes"] == n-M["compare"](partial, body_bytes), "previous partial")
        details[v] = dict(sha256=digest(partial), prior_equal=r["raw_equal_bytes"], solved=accepted,
                          earlier_trial=digest(trial), unresolved=sorted(gaps))
    results["linked-comparison.json"] = (json.dumps(output, separators=(",", ":"), sort_keys=True)+"\n").encode()
    return results

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    harness = base / CENSUS / "harness"
    require(digest((harness / "Cargo.lock").read_bytes()) == LOCK, "locked probe")
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                            "--manifest-path", harness / "Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                            "--target-dir", out], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
            directory = out / "x86_64-unknown-linux-gnu/release/deps"
        results = generate(base, directory, image)
    from byte_progress import load_registry
    path = (args.registry or base.parent / "byte-windows.json").resolve()
    output = json.loads(results["linked-comparison.json"])
    windows = load_registry(path.parents[1], path)["windows"]
    for r in output["records"]:
        row, = [w for w in windows if w["target"] == "node115" and
                r["start"] < w["end"] and w["start"] < r["end"]]
        require(all(row[k] == r[k] for k in ("id", "start", "end", "dependency")) and
                r["sha256"] == row["target_body_sha256"], "registry identity")
    print("node #115", TARGET)
    print(len(output["records"]), "FDEs,", output["raw_equal_before"], "before,", output["bytes"], "after")
    print(sum(len(r["candidates"]) for r in output["records"]), "trials,",
          len(output["reference_groups"]), "references,",
          sum(r["wrong_binding_mismatches"] for r in output["records"]), "shifted operand differences")
    for name, blob in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay "+name)
        print(digest(blob), name)


if __name__ == "__main__":
    main()
