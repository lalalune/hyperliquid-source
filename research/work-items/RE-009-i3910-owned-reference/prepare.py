"""Prepare original core-open crate, changing only its scratch dependency resolution."""
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from hashlib import sha256

repo, stage = [Path(p).resolve() for p in sys.argv[1:]]
stage.mkdir(parents=True)
(stage/"src").symlink_to(repo/"src")
items = Path("research/work-items")
(stage/items).mkdir(parents=True)
for work in ("core-open", "db-hub-ownership"):
    folder = items/("RE-009-node115-"+work)
    shutil.copytree(repo/folder, stage/folder)
p = stage/items/"RE-009-node115-core-open"
before = tomllib.loads((p/"Cargo.lock").read_text())["package"]
with (p/"Cargo.toml").open("a") as out:
    print("\n[patch.crates-io]", file=out)
    for name in ("bindgen", "jobserver", "librocksdb-sys", "peeking_take_while", "prettyplease", "rocksdb"):
        entry, = [r for r in before if r["name"] == name]
        relative = Path("../../../src/node115-db/vendor")/(name+"-"+entry["version"])
        manifest = tomllib.loads((p/relative/"Cargo.toml").read_text())
        assert manifest["package"]["version"] == entry["version"]
        print(f'{name} = {{ path = "{relative}" }}', file=out)
out = subprocess.check_output(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"], cwd=p)
(stage/"metadata.json").write_bytes(out)
after = tomllib.loads((p/"Cargo.lock").read_text())["package"]
def ids(lst):
    return {(e["name"], e["version"]) for e in lst}
print("lock",sha256((p/"Cargo.lock").read_bytes()).hexdigest())
print("removed", sorted(ids(before)-ids(after)), "added", sorted(ids(after)-ids(before)))
print("rock deps", [e["name"] for e in after if "rocks" in e["name"]])
