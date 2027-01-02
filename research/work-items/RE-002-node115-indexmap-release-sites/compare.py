"""Check Rust source positions against ELF relocation-backed location records."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MARKERS = (("src/map.rs", "let entry = &self.as_entries()[i]", "self.as_entries"),
           ("src/map.rs", "let entry = &mut self.as_entries_mut()[i]", "self.as_entries_mut"),
           ("src/map/core.rs", "Some(mem::replace(&mut self.entries[i].value", "[i]"),
           ("src/map/core.rs", "let try_add = try_capacity - entries.len();", "try_capacity"),
           ("src/map/core.rs", "entries[i].hash.get()", "entries[i]"),
           ("src/map/core.rs", "equivalent(key, &entries[i].key)", "entries[i]"),
           ("src/map/core.rs", 'expect("index not found")', "expect"),
           ("src/map/core.rs", "assert!(indices.capacity() - indices.len()", "assert!"),
           ("src/map/core.rs", "indices.len(), |_| unreachable!()", "unreachable!"),
           ("src/map/core.rs", "additional > self.entries.capacity()", "self.entries"),
           ("src/map/core/entry.rs", "&self.entries[self.index()].key", "[self.index()]"),
           ("src/map/core/entry.rs", "&self.entries[self.index()].value", "[self.index()]"),
           ("src/map/core/entry.rs", "&mut self.entries[index].value", "[index]"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def locations(image):
    sec = {s["name"]: s for s in sections(image)}
    text, data, reloc = (sec[name] for name in (".rodata", ".data.rel.ro", ".rela.dyn"))
    paths = {}
    strings = image[text["offset"]:text["offset"] + text["size"]]
    for filename in sorted({f for f, _, _ in MARKERS}):
        suffix = ("/z_vendor/indexmap/" + filename).encode() + b"\0"
        assert strings.count(suffix) == 1
        pos = strings.index(suffix)
        start = strings.rindex(b"\0", 0, pos) + 1
        paths[text["address"] + start] = filename, pos + len(suffix) - 1 - start
    records = defaultdict(list)
    table = image[reloc["offset"]:reloc["offset"] + reloc["size"]]
    for addr, kind, addend in struct.iter_unpack("<QQq", table):
        if kind != 8 or addend not in paths:
            continue
        name, size = paths[addend]
        index = addr - data["address"]
        if not 0 <= index <= data["size"] - 24:
            continue
        zero, length, line, column = struct.unpack_from("<QQII", image, data["offset"] + index)
        if zero == 0 and length == size:
            records[name, line, column].append(addr)
    return records


def compare(versions, crates):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == TARGET
    sites = locations(image)
    releases = []
    for version, checksum in versions.items():
        root = "indexmap-" + version
        path = crates / (root + ".crate")
        assert sha(path.read_bytes()) == checksum
        with tarfile.open(path, "r:gz") as archive:
            members = set(archive.getnames())
            sources = {}
            for name in sorted({f for f, _, _ in MARKERS}):
                member = root + "/" + name
                if member in members:
                    sources[name] = archive.extractfile(member).read()
            revision = json.load(archive.extractfile(root + "/.cargo_vcs_info.json"), object_pairs_hook=_strict_object_pairs_264_2334)["git"]["sha1"]
        evidence = []
        for name, pattern, expression in MARKERS:
            lines = sources.get(name, b"").decode().splitlines()
            candidates = []
            for lineno, line in enumerate(lines, 1):
                if pattern not in line:
                    continue
                column = line.index(expression, line.index(pattern)) + 1
                addresses = sorted(sites.get((name, lineno, column), ()))
                candidates.append(dict(line=lineno, column=column, descriptors=addresses))
            evidence.append(dict(file=name, candidates=candidates))
        hits = sum(any(p["descriptors"] for p in e["candidates"]) for e in evidence[:4])
        releases.append(dict(version=version, sha256=checksum, revision=revision,
                             source_hashes={k: sha(v) for k, v in sources.items()},
                             observations=evidence, initial_matches=hits,
                             matched_positions=sum(bool(p['descriptors']) for obs in evidence
                                                   for p in obs['candidates'])))
    best = [r for r in releases if r["initial_matches"] == 4]
    print("releases", len(releases), "complete", [r["version"] for r in best])
    for r in best:
        print(r["version"], [(p["line"], p["column"], len(p["descriptors"]))
                             for t in r["observations"] for p in t["candidates"] if p["descriptors"]])
    assert len(releases) == 33 and [r["version"] for r in best] == ["2.10.0"]
    positive = []
    for obs in best[0]["observations"]:
        found = [p for p in obs["candidates"] if p["descriptors"]]
        assert found
        for item in found:
            assert not sites.get((obs["file"], item["line"], item["column"] + 1))
            positive.extend(item["descriptors"])
    assert len(positive) == len(set(positive)) == 52
    assert len(sites) == 14 and sorted(positive) == sorted(a for values in sites.values() for a in values)
    print("descriptors", len(positive), "shifted columns rejected", len(sites))
    return dict(target_sha256=TARGET, releases=releases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    releases = json.loads((HERE / "versions.json").read_bytes(), object_pairs_hook=_strict_object_pairs_264_2334)
    doc = compare(releases, args.archives)
    encoded = (json.dumps(doc, indent=2) + "\n").encode()
    report = HERE / "comparison.json"
    if args.write:
        report.write_bytes(encoded)
    else:
        assert report.read_bytes() == encoded
    print(sha(encoded), report.name)
