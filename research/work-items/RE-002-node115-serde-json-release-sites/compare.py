"""Compare vendor positions with the pinned serde_json release archives, offline."""
import argparse
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = b"/z_vendor/serde_json/src/"


def digest(data):
    return sha256(data).hexdigest()


def locations(image):
    assert digest(image) == TARGET
    sec = {s["name"]: s for s in sections(image)}
    ro, relro, rela = (sec[k] for k in (".rodata", ".data.rel.ro", ".rela.dyn"))

    def contents(section):
        base = section["offset"]
        return image[base:base + section["size"]]

    strings, records = contents(ro), contents(relro)
    positions = defaultdict(list)
    for addr, kind, addend in struct.iter_unpack("<QQq", contents(rela)):
        start, off = addend - ro["address"], addr - relro["address"]
        if kind != 8 or not 0 <= start < len(strings) or not 0 <= off <= len(records) - 24:
            continue
        zero, size, line, col = struct.unpack_from("<QQII", records, off)
        if zero or size < len(PREFIX) or start + size > len(strings) or not line or not col:
            continue
        # Reject non-path slices before copying any large strings.
        if PREFIX not in strings[start:start + min(size, 512)]:
            continue
        path = strings[start:start + size]
        if not path.endswith(b".rs") or b"\0" in path:
            continue
        name = path.split(b"/z_vendor/serde_json/")[-1].decode()
        positions[name, line, col].append([addr, addend])
    assert len(positions) == 59 and len({a for s in positions.values() for a, _ in s}) == 372
    return dict(sorted(positions.items()))


def inspect_release(cache, version, checksum, positions):
    name = "serde_json-" + version
    raw = (cache / (name + ".crate")).read_bytes()
    assert digest(raw) == checksum
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        def read(filename):
            return archive.extractfile(name + "/" + filename).read()

        revision = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
        files = {f: read(f).decode().splitlines() for f, _, _ in positions}
    bad, hashes = [], []
    for i, (filename, line, col) in enumerate(positions):
        lines = files[filename]
        source = lines[line - 1] if line <= len(lines) else ""
        if col > len(source) or source[col - 1].isspace():
            bad.append(i)
        hashes.append(digest(source.encode()))
    return dict(version=version, crate_sha256=checksum, revision=revision,
                occupied=len(positions) - len(bad), missing_or_blank=bad, lines=hashes)


def compare(cache):
    versions = json.loads((HERE / "versions.json").read_bytes())
    assert list(versions) == [f"1.0.{i}" for i in range(120, 158)]
    positions = locations((ROOT / "artifacts/node/115/hl-node").read_bytes())
    releases = [inspect_release(cache, v, h, positions) for v, h in versions.items()]
    selected = [row for row in releases if not row["missing_or_blank"]]
    assert [s["version"] for s in selected] == [f"1.0.{i}" for i in range(149, 153)]
    reference = selected[0]["lines"]
    assert all(row["lines"] == reference for row in selected)
    for row in releases:
        row["different_lines"] = [i for i, h in enumerate(row.pop("lines")) if h != reference[i]]
    sites = [dict(file=f, line=l, column=c, descriptors=sorted(positions[f, l, c]), line_sha256=h)
             for (f, l, c), h in zip(positions, reference)]
    return dict(target_sha256=TARGET, sites=sites, releases=releases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = compare(args.archives)
    path = HERE / "comparison.json"
    report = (json.dumps(result, indent=2) + "\n").encode()
    if args.write:
        path.write_bytes(report)
    assert path.read_bytes() == report
    print(TARGET, "59 sites / 372 descriptors")
    print("Full position sets", [r["version"] for r in result["releases"] if not r["missing_or_blank"]])
    print(digest(report), path.name)
