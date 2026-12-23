"""RE-010 #3912 (script of RE-009-node115-abci-data-inventory): files named by the panic Locations of data.tsv that no data window covers (coverage.tsv snapshot)."""
import collections
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
import ownership  # noqa: E402


def group(path):
    for prefix, name in (("/rustc/", "rust sysroot"), ("/home/ubuntu/hl/code_Mainnet/z_vendor/", "vendored crate")):
        if path.startswith(prefix):
            rest = path[len(prefix):]
            return name + " " + (rest.split("/")[2] if name == "rust sysroot" else rest.split("/")[0])
    return "first-party " + path


def main():
    locations = ownership.Image(ownership.TARGET.read_bytes()).locations()
    total, open_ = collections.Counter(), collections.Counter()
    with (HERE / "coverage.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["kind"] != "location":
                continue
            name = group(locations[int(row["address"], 16)])
            total[name] += 1
            open_[name] += row["window"] == "open"
    for name in sorted(total, key=lambda n: (-open_[n], n)):
        print(f"{open_[name]:4} open of {total[name]:4}  {name}")
    print("locations", sum(total.values()), "open", sum(open_.values()))


if __name__ == "__main__":
    main()
