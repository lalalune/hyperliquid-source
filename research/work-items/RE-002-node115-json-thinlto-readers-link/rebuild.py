"""Compare all remaining Wave 3 and Wave 4 serde_json::de::from_trait wrappers against #115."""
import argparse
from collections import defaultdict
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
C["CENSUS"][4] = (
    "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
    "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16",
)
STARTS = (0x1574f20, 0x1575240, 0x16ffa00, 0x1d736f0, 0x1d74c50,
          0x3ef1790, 0x47798c0, 0x5257fc0, 0x5258520, 0x5258bc0)


def generate(base, directory, image):
    prior, frames, links, body, known, callers, proof = C["thin_inputs"](base, directory, image, STARTS, (3, 4))
    file = base / "RE-002-node115-json-reader-error-copies-link/linked-comparison.json"
    report = json.loads(file.read_bytes())
    require(digest(file.read_bytes()) == proof["inputs"][str(file.relative_to(base))], "error constructor list")
    peek = sorted(row["start"] for row in report["records"] if row["length"] == 102)
    require(len(peek) == 9 and all(t not in callers for t in peek), "disjoint reader helpers")

    def transfers(v):
        block = body(v)
        direct, indirect = defaultdict(list), defaultdict(list)
        for pc, n, op, operands in prior["MD"].disasm_lite(block, v):
            if op not in ("call", "jmp"):
                continue
            offset = pc-v
            if n == 5 and block[offset] in (0xe8, 0xe9):
                t = pc+n+struct.unpack_from("<i", block, offset+1)[0]
                if t in frames and t not in callers and t != v:
                    direct[t].append(offset+1)
            if n == 6 and block[offset:offset+2] in (b"\xff\x15", b"\xff\x25"):
                t = pc+n+struct.unpack_from("<i", block, offset+2)[0]
                indirect[t].append(offset+2)
        return direct, indirect

    def possible(t, block):
        for opcode in (b"\xe8", b"\xe9"):
            start = block.find(opcode)
            while 0 <= start <= len(block)-5:
                if t+start+5+struct.unpack_from("<i", block, start+1)[0] in peek:
                    return True
                start = block.find(opcode, start+1)
        return False

    readers, pairs = {}, []
    extents = {}
    free = known[9, "_rjem_sdallocx"]
    inspected = 0
    for t in frames:
        if t in callers or not possible(t, body(t)):
            continue
        inspected += 1
        direct, indirect = transfers(t)
        triggers = {q: direct[q] for q in peek if q in direct}
        if not triggers:
            continue
        readers[t] = dict(sha256=digest(body(t)), length=len(body(t)), calls=triggers)
        # Possible BTreeMap cleanup. The reader uses both callees. The
        # short one must also call the long one, which has allocator calls.
        small = [q for q in direct if 64 <= frames[q]["end"]-q < 256]
        large = {q for q in direct if 256 <= frames[q]["end"]-q < 2048}
        for drop in small:
            if drop not in extents:
                extents[drop] = transfers(drop)
            paths = extents[drop][0]
            for iterator in sorted(large.intersection(paths)):
                if iterator not in extents:
                    extents[iterator] = transfers(iterator)
                calls = extents[iterator][1].get(free, [])
                if len(calls) >= 2:
                    pairs.append(dict(reader=t, iterator=iterator, drop=drop, free=calls, edges=[
                        direct[iterator], direct[drop], paths[iterator]]))

    pools = dict(reader=sorted(readers), peek=peek,
                 iterator=sorted({p["iterator"] for p in pairs}), drop=sorted({p["drop"] for p in pairs}))
    choices = {}
    roles = {}
    for v, (row, obj, func) in callers.items():
        require(func[0].startswith("_ZN10serde_json2de10from_trait") and
                row["dependency"] == "vendored-crates", "reader scope")
        saved = proof["prior"][v]["retained"]
        axes, names = [], []
        for p, k, a, name in relocations(obj, func):
            if p in saved:
                names.append("prior")
                axes.append([saved[p]])
                continue
            require(k == 4 and a == -4, "direct reader field")
            if "10peek_error" in name:
                role = "peek"
            elif "10dying_next" in name:
                role = "iterator"
            elif "4drop" in name:
                role = "drop"
            else:
                require("deserialize" in name, "input reader")
                role = "reader"
            axes.append(pools[role])
            names.append(role)
        require(names.count("peek") == names.count("reader") == 1, "one reader and one constructor")
        choices[v], roles[v] = axes, names
    proof.update(readers=readers, pairs=pairs, roles=roles, inspected=inspected)
    results = C["evaluate"](prior, image, frames, links, callers, choices, proof)
    for row in json.loads(results["linked-comparison.json"])["records"]:
        named = dict(zip(roles[row["start"]], row["bindings"], strict=True))
        require(named["peek"] in readers[named["reader"]]["calls"], "same error helper")
        if "drop" in named:
            require(any(all(p[k] == named[k] for k in ("reader", "iterator", "drop")) for p in pairs),
                    "cleanup pair belongs to the same reader")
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
    projects = (("wave3", "w3cs"), ("wave3", "w3_matrix"))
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
