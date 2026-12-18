"""Check that the two readers report the same negative result on identical inputs."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-l1shared-low-expiry-unwind"))
import verify as expiry

previous = "7596312b98318c050ffc8365ff8b9bca2db7eecb04ad525bc55d4cc05a92d606"
parser = argparse.ArgumentParser()
parser.add_argument("--builds", type=Path)
args = parser.parse_args()
current = expiry.u
archive = json.loads((expiry.HERE / "records.json").read_bytes())["comparison"]
expiry.require(expiry.digest(current.TARGET.read_bytes()) == expiry.SHA, "target")
print(expiry.SHA, "reader", expiry.digest(expiry.READER.read_bytes()))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp).resolve()
    old = path / "reader.py"
    ref = "327b4d34de:" + expiry.READER.relative_to(expiry.ROOT).as_posix()
    old.write_bytes(subprocess.check_output(["git", "show", ref]))
    expiry.require(expiry.digest(old.read_bytes()) == previous, "old reader")
    prior = expiry.load("archived_reader", old)
    results = []
    for folder in ("first", "second"):
        binary = (args.builds / folder / "release" / expiry.p.BIN if args.builds
                  else expiry.build(path / folder))
        for reader in (prior, current):
            expiry.u = reader
            result = expiry.inspect(reader.Image(current.TARGET), binary)
            expiry.require(expiry.controls(result) == 170, "controls")
            results.append(result)
    expiry.require(all(item == results[0] for item in results), "reader or build drift")
    diff = [key for key in archive if archive[key] != result[key]]
    expiry.require(set(diff) <= {"compiled_start", "compiled_hex", "text_sha256"}, "metadata drift")
    before, after = (bytes.fromhex(r["compiled_hex"]) for r in (archive, result))
    print("two builds, two readers agree, 170 controls per comparison")
    print("archive differences", diff, hex(result["compiled_start"]), result["text_sha256"])
    print("compiled byte differences", [i for i, (a,b) in enumerate(zip(before, after)) if a != b])
