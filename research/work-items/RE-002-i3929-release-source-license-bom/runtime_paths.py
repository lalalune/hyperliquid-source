"""#3929 area 5. Compare the notice collector's graph with #115 source path markers."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

from audit import TARGET_SHA256, load_json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def inventory(image, paths, bom):
    require(sha256(image).hexdigest() == TARGET_SHA256 == bom["target"]["sha256"], "target digest")
    require(paths and paths == sorted(set(paths)), "package order or multiplicity")
    require(len({Path(p).name for p in paths}) == len(paths), "notice directory collision")
    vendors = {row["path"]: row for row in bom["vendored_crates"]}
    require(len(vendors) == len(bom["vendored_crates"]), "duplicate vendor path")
    # As in tools/build_provenance.py. Retain the offset of the first marker,
    # not the machine-specific prefix of the source path.
    markers = {}
    for hit in re.finditer(rb"z_vendor/([A-Za-z0-9_.+-]+)/", image):
        name = hit[1].decode("ascii")
        markers.setdefault(name, []).append(hit.start())

    rows = ["package_path\tname\tversion\tobservation\tdirectory@first_file_offset:count"]
    result = Counter()
    for path in paths:
        require(path in vendors and vendors[path]["in_hl_node_lock"], "unexpected package")
        rec = vendors[path]
        name, version = rec["name"], rec["version"]
        manifest = (ROOT / path / "Cargo.toml").read_bytes()
        require(sha256(manifest).hexdigest() == rec["manifest_sha256"], "manifest digest")
        pattern = re.compile(re.escape(name) + r"-\d+\.\d+\.\d+[-.0-9A-Za-z+_]*")
        tags = sorted(k for k in markers if k == name or pattern.fullmatch(k))
        if name + "-" + version in tags:
            status = "same spelling"
        elif name in tags:
            status = "unversioned"
        elif tags:
            status = "other version"
        else:
            status = "no marker"
        result[status] += 1
        found = ",".join(f"{k}@{markers[k][0]:#x}:{len(markers[k])}" for k in tags)
        rows.append("\t".join((path, name, version, status, found or "-")))
    return ("\n".join(rows) + "\n").encode(), result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("packages", type=Path, help="PACKAGES written by src/hl-node/collect-notices.sh")
    args = parser.parse_args()
    names = ("README.md", "audit.py", "bom.json", "offline.log", "runtime.tsv", "runtime_paths.py")
    manifest = "".join(f"{sha256((HERE / f).read_bytes()).hexdigest()}  {f}\n" for f in names)
    require((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "packet manifest")
    paths = args.packages.read_text().splitlines()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    bom = load_json(HERE / "bom.json")
    rows, counts = inventory(image, paths, bom)
    require(rows == (HERE / "runtime.tsv").read_bytes(), "runtime inventory")
    print(len(paths), "packages", dict(sorted(counts.items())))
    # Try deletion and two count-preserving substitutions.
    for changed in (paths[:-1], paths[:-1] + [paths[0]], sorted(paths[1:] + ["src/absent/vendor/unlisted"])):
        try:
            alternate, _ = inventory(image, changed, bom)
        except ValueError:
            continue
        require(alternate != rows, "accepted changed package list")
    print("detected omitted, duplicated and unlisted package paths")


if __name__ == "__main__":
    main()
