#!/usr/bin/env python3
"""Recover this packet's exact input sets from Git without a mutable registry."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, "tools")
from byte_progress import load_registry, require

HERE = Path(__file__).resolve().parent
EARLIER = "6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0"
INVENTORY = "540456efba8cb704a9b9614bd9c6be8e1917f581"
LIST = "research/work-items/RE-006-i3915-orderbook-ownership-inventory/inventory.tsv"
REGISTRY = "research/data-windows.json"


def show(commit, path):
    return subprocess.check_output(["git", "show", f"{commit}:{path}"])


def consumers(commit):
    rows = csv.DictReader(show(commit, LIST).decode().splitlines(), delimiter="\t")
    return {(int(r["start"], 16), int(r["end"], 16)) for r in rows
            if r["owner"] == "orderbook" and r["class"] in {"reviewed-first-party", "core-file"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="prior.json under an existing work directory")
    args = parser.parse_args()
    old, new = consumers(EARLIER), consumers(INVENTORY)
    require(old < new, "inventory changed")
    records = {(a, b, "inventory" if (a, b) in old else "extension") for a, b in new}
    records |= {(0x25eacf0, 0x25ead1f, "Tif"), (0x25fe820, 0x25fe966, "Tif")}
    with (HERE/"consumers.tsv").open() as stream:
        actual = [(int(r["start"], 16), int(r["end"], 16), r["selection"])
                  for r in csv.DictReader(stream, delimiter="\t")]
    require(len(actual) == len(records) and set(actual) == records, "consumer selection")
    print("confirmed consumers", len(old), "+", len(new-old), "+ 2")
    shards = json.loads(show(INVENTORY, REGISTRY))["shards"]
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        command = ["git", "archive", "--format=tar", INVENTORY, REGISTRY, *shards]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                tf.extractall(tmp, filter="data")
            require(proc.wait() == 0, "snapshot extraction")
        rows = load_registry(Path(tmp), REGISTRY)["data_windows"]
        values = sorted((r["address"], r["size"]) for r in rows
                        if r["target"] == "node115" and r["section"] == ".rodata")
    data = json.dumps(values, separators=(",", ":"), sort_keys=True).encode()
    print("prior .rodata intervals", len(values), hashlib.sha256(data).hexdigest())
    args.output.write_bytes(data)


if __name__ == "__main__":
    main()
