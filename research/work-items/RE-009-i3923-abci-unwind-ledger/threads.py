"""Collect unlinked unwind frames from the existing ABCI thread and batch probes."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

from ledger import HERE, ITEMS, require, uc
from orders import recover

CASES = [
    ("line-count-watch", "watch", 0x2C7D950),
    ("state-decode-thread", "load", 0x4D99190),
    ("batch-fold", None, 0x2706500),
    ("batch-runner-parallel", "run", 0x22ED710),
]


def replay(case, target, out):
    name, variant, va = case
    folder = ITEMS / ("RE-009-node115-abci-" + name)
    spec = importlib.util.spec_from_file_location("probe", folder / "record.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    builder = probe.runner if name.startswith("batch-") else probe
    deps = out / "deps"
    if not deps.exists():
        builder.dependencies(deps)
    dest = out / name
    args = [] if variant is None else [variant]
    probe.rustc(dest, *args, deps / "release/deps")
    return recover(folder, va, target, dest)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        for case in CASES:
            # The fold and runner use the same locked rayon build.
            out = Path(tmp) / case[0].split("-")[0]
            out.mkdir(exist_ok=True)
            row = replay(case, target, out)
            records.append(row)
            print(hex(row["start"]), "recovered", file=sys.stderr, flush=True)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "threads.json").read_text(), "thread and batch replay")


if __name__ == "__main__":
    main()
