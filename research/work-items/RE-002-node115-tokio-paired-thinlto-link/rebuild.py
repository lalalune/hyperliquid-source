"""Extend the Tokio paired caller proof to the eight ThinLTO inputs."""
from pathlib import Path
from hashlib import sha256
import argparse
import json
import runpy


HERE = Path(__file__).resolve().parent
PINS = {
    "RE-002-node115-thinlto-wave2-census/bodies.bin":
        "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    "RE-002-node115-thinlto-wave2-census/census.json":
        "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    "RE-002-node115-zforks-thinlto-byte-matches/bodies.bin":
        "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7",
    "RE-002-node115-zforks-thinlto-byte-matches/records.json":
        "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
}
PREVIOUS = "2a9221cabfe5427ab3051f176c2d1c7dc300681f897eed0b7a9ba438e700834b"
SLOTS = "research/work-items/RE-002-node115-thinlto-external-slots-link"
SLOT_CODE = "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43"
SLOT_REPORT = "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"
helper = HERE.parent/"RE-002-node115-tokio-paired-tasks-link/rebuild.py"
if sha256(helper.read_bytes()).hexdigest() != "97f54c124e2e37d97a42d6940a34a1a13fc37f0a20f851b3231f4ee321630efb":
    raise ValueError("paired tasks helper")
base = runpy.run_path(str(helper))
checked, digest, require, apply = (base[k] for k in ("checked", "digest", "require", "apply"))


def registry(path, h):
    return {r["id"]: r for r in json.loads(checked(path, h))["windows"] if r["target"] == "node115"}


def rebuild(args):
    # Complete all independent predictions before opening any partially
    # linked bodies. Only archived compiler sections enter the predictor.
    images = base["rebuild"](args, PINS, 8)
    code = images["linked-code.bin"]
    report = json.loads(images["linked-comparison.json"])
    root = args.input_root
    original = registry(root/"research/byte-windows.json", report["registry_sha256"])
    prior = registry(root/"previous.json", PREVIOUS)
    linked = checked(root/SLOTS/"linked-code.bin", SLOT_CODE)
    slots = json.loads(checked(root/SLOTS/"linked-comparison.json", SLOT_REPORT))
    report["history"] = dict(registry=PREVIOUS, code=SLOT_CODE, report=SLOT_REPORT)
    for rec in report["records"]:
        old = prior[rec["id"]]
        require(old.get("prior_candidate", old) == original[rec["id"]], "original candidate")
        build, = rec["builds"]
        pos, n, va = rec["offset"], rec["length"], rec["start"]
        image = code[pos:pos+n]
        src = build["source"]
        raw = (root/src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
        require(digest(raw) == rec["unlinked_sha256"], "original image")
        if "prior_candidate" in old:
            prev = old["source"]
            ref = old["relocations"]
            require(prev["path"] == SLOTS+"/linked-code.bin"
                    and ref["path"] == SLOTS+"/linked-comparison.json", "slot inputs")
            index = ref["pointer"][1]
            spec = slots["records"][index]
            require(ref["pointer"] == ["records", index, "relocations"]
                    and spec["id"] == rec["id"] and spec["unlinked_sha256"] == digest(raw)
                    and spec["target_body_sha256"] == rec["sha256"], "slot record")
            seen = linked[prev["offset"]:prev["offset"]+n]
            require(prev["offset"] == spec["source_offset"] and digest(seen) ==
                    spec["source_body_sha256"] == prev["body_sha256"], "previous image")
            placed = spec["placed"]
            remaining = [r["offset"] for r in spec["relocations"]]
            require(sorted(placed+remaining) == sorted(f[0] for f in build["fields"]), "partition")
            subset = [f for f in build["fields"] if f[0] in placed]
            require(len(placed) == len(subset) and apply(raw, va, subset) == seen, "previous predictions")
            require(all(image[p:p+4] == seen[p:p+4] for p in placed), "prior operands")
            require(sum(a == b for a, b in zip(image, seen)) == spec["after"], "prior comparison")
        else:
            require(rec["id"].startswith("node115-zforks-"), "missing partial")
            index, placed, seen = None, [], raw
        rec["previous"] = dict(index=index, placed=placed, sha256=digest(seen),
                               equal_bytes=sum(a == b for a, b in zip(image, seen)))
    require(sum(r["previous"]["index"] is not None for r in report["records"]) == 7, "predecessors")
    images["linked-comparison.json"] = (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()
    return images


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
