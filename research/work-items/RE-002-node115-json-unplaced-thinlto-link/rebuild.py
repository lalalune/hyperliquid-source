"""Compare #115 ThinLTO JSON callers without pre-existing external slot placements."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE.parent / "RE-002-node115-json-result-thinlto-link/rebuild.py"))
TARGET, digest, require, relocations = [C[k] for k in ("TARGET", "digest", "require", "relocations")]
STARTS = (0x1d75500, 0x1d77970, 0x5102600)


def generate(base, directory, image):
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    inputs, hashes, callers, previous, aliases = {}, {}, {}, {}, {}

    def archive(path, expected):
        data = path.read_bytes()
        require(digest(data) == expected, "input "+path.name)
        inputs[str(path.relative_to(base))] = expected
        return data

    objects = {}
    for wave in (2, 3):
        folder = base / f"RE-002-node115-thinlto-wave{wave}-census"
        report_sha, code_sha = C["CENSUS"][wave]
        report = json.loads(archive(folder / "census.json", report_sha))
        require(report["target"]["sha256"] == TARGET, "census target")
        code = archive(folder / "bodies.bin", code_sha)
        for i, row in enumerate(report["records"]):
            objects[row["symbol"]] = row["cgu"]
            v = row["start"]
            if v not in STARTS:
                continue
            label = row["bin_name"]
            harness = label.removeprefix("thinlto_")
            lock, = [x for x in report["locks"] if x["bin_name"] == label]
            group = "std-vendor" if harness == "sv1" else "wave3"
            archive(base / f"RE-002-node115-thinlto-{group}-census" / harness / "Cargo.lock", lock["sha256"])
            name = row["cgu"]
            raw = (directory / name).read_bytes()
            obj = prior["NAME"]["Object"](raw)
            hashes[name] = digest(raw)
            func, = [s for s in obj.syms if s[1] == 2 and s[4] and s[0] == row["symbol"]]
            start = row["source_offset"]
            original = code[start:start+func[4]]
            require(obj.symbol_bytes(func) == original and row["dependency"] == "vendored-crates" and
                    row["crate"] == "serde_json", "original JSON function")
            fields = relocations(obj, func)
            require([dict(offset=p, kind=k, addend=a, width=4) for p,k,a,n in fields] == row["relocations"]
                    and all(k == 4 and a == -4 for p,k,a,n in fields), "original calls")
            uid = f"node115-w2-thinlto-{v:x}" if wave == 2 else f"node115-w3-thinlto-vendored-crates-{v:x}"
            callers[v] = (dict(row, source_symbol=func[0], id=uid, relocations=[
                dict(offset=p, width=4, type=k, addend=a) for p,k,a,_ in fields]), obj, func)
            previous[v] = dict(wave=wave, index=i, object=name, sha256=digest(original),
                               retained={}, source_offset=start)
            aliases[v] = row["candidate_symbols"]
    require(sorted(callers) == list(STARTS), "scope")
    frames, links, body, _ = C["prepare"](base, image, prior, archive, callers)
    folder = base / "RE-002-node115-json-reader-error-copies-link"
    earlier = json.loads(archive(folder / "linked-comparison.json",
        "f20d020d4878ae314a0aaf7e9dfaa98a583e2c130c9cf98b62cbd2a4d80902e2"))
    data = archive(folder / "linked-code.bin", earlier["linked_sha256"])
    error = {}
    for row in earlier["records"]:
        if row["length"] == 71:
            q, j = row["start"], row["offset"]
            require(body(q) == data[j:j+71] and digest(body(q)) == row["sha256"], "error constructor")
            error[q] = row["sha256"]

    proof = dict(inputs=inputs, objects=hashes, prior=previous, aliases=aliases, errors=error)
    helpers = {}

    def shapes(owner, name, part):
        _, obj, fn = callers[owner]
        symbol, = {name for p, k, a, name in relocations(obj, fn) if part in name}
        # The end-of-buffer helper is defined in another section of this
        # locked harness. Search the compiled objects before scanning the ELF.
        if part == "end_raw_buffering":
            path = directory / objects[symbol]
            blob = path.read_bytes()
            obj = prior["NAME"]["Object"](blob)
            hashes[path.name] = digest(blob)
        func, = [s for s in obj.syms if s[0] == symbol and s[1] == 2 and s[4]]
        original = obj.symbol_bytes(func)
        fields = relocations(obj, func)
        hits = []
        for q, fde in frames.items():
            if q in callers or fde["end"]-q != len(original):
                continue
            trial = bytearray(body(q))
            for p,k,a,n in fields:
                require(original[p:p+4] == bytes(4) and k in (2, 4, 9), "helper geometry")
                trial[p:p+4] = bytes(4)
            if trial == original:
                hits.append(q)
        helpers[name] = dict(source_symbol=func[0], section=func[2], fields=fields, length=len(original),
                             sha256=digest(original), starts=sorted(hits))
        return sorted(hits)

    require(not shapes(STARTS[0], "local_error", "5error"), "earlier error form remains unmatched")
    ignore = shapes(STARTS[1], "skip", "ignore_value")
    end = shapes(STARTS[1], "end", "end_raw_buffering")
    signed = shapes(STARTS[2], "signed", "write_sint")
    unsigned = shapes(STARTS[2], "unsigned", "write_uint")
    reserve = {}
    for q in unsigned:
        fields = helpers["unsigned"]["fields"]
        require(len(fields) == 9 and all(k == 4 and "do_reserve_and_handle" in name
                                         for p,k,a,name in fields), "reserve roles")
        t, = {q+p-a+struct.unpack_from("<i", body(q), p)[0] for p,k,a,_ in fields}
        require(t in frames and t not in callers, "reserve destination")
        reserve[q] = t

    # Different inlining gives another signed writer layout. Keep every
    # candidate in this size class making eight or more calls to one reserve.
    alternatives = {}
    for q, frame in frames.items():
        if q in callers or not 1024 <= frame["end"]-q < 1280:
            continue
        block = body(q)
        if block.count(b"\xe8") < 8:
            continue
        calls = Counter()
        for pc, n, op, operands in prior["MD"].disasm_lite(block, q):
            if op == "call" and n == 5 and block[pc-q] == 0xe8:
                calls[pc+n+struct.unpack_from("<i", block, pc-q+1)[0]] += 1
        for t in reserve.values():
            if calls[t] >= 8:
                alternatives[q] = dict(reserve=t, calls=calls[t], length=len(block), sha256=digest(block))
    pools = dict(error=sorted(error), ignore_value=ignore, end_raw_buffering=end,
                 write_uint=unsigned, write_sint=sorted(set(signed).union(alternatives)),
                 do_reserve_and_handle=sorted(set(reserve.values())))
    choices = {}
    for v, (row, obj, func) in callers.items():
        axes = []
        for p,k,a,symbol in relocations(obj, func):
            role, = [key for key in pools if key in symbol]
            axes.append(pools[role])
        choices[v] = axes
    proof.update(helpers=helpers, reserve=reserve, alternatives=alternatives)
    # No measured code was needed to construct the sets above.
    for v, (row, obj, func) in callers.items():
        target = prior["read_va"](image, v, func[4])
        count = sum(x == y for x,y in zip(target, obj.symbol_bytes(func), strict=True))
        row["raw_equal_bytes"] = previous[v]["raw_equal_bytes"] = count
    results = C["evaluate"](prior, image, frames, links, callers, choices, proof)
    writer, = [r for r in json.loads(results["linked-comparison.json"])["records"] if r["start"] == STARTS[2]]
    s, u, a, b = writer["bindings"]
    require(reserve[u] == alternatives[s]["reserve"] == a == b, "shared reserve helper")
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
    projects = (("std-vendor", "sv1"), ("wave3", "w3_revm41"), ("wave3", "w3_matrix"))
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            for group, name in projects:
                harness = base / f"RE-002-node115-thinlto-{group}-census" / name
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
    print(sum(sum(trial["combinations"].values()) for trial in output["placement_evidence"]["trials"].values()), "trials,",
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
