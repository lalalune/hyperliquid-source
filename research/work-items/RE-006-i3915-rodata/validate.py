#!/usr/bin/env python3
"""Recheck the shard in isolation with the repository's actual comparison API."""
import json
import os
from pathlib import Path
import shutil
import tempfile

from compare import REPORT, PAYLOAD, ROOT, SHA, SHARD, digest, require
from byte_progress import load_coverage


def main():
    registry = "research/data-windows.json"
    image = "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", ROOT/"work")) as tmp:
        root = Path(tmp)
        # A private index ensures this check also works before shard integration.
        for name in ["provenance/artifacts.json", image, REPORT, PAYLOAD, SHARD]:
            (root/name).parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(ROOT/name, root/name)
            except OSError:
                shutil.copyfile(ROOT/name, root/name)
        pins = {name: digest((ROOT/name).read_bytes()) for name in (REPORT, PAYLOAD)}
        row = dict(schema_version=1, targets={"node115": dict(path=image, sha256=SHA)},
                   windows=[], data_windows=[], shards=[SHARD], evidence_sha256=pins)
        (root/registry).write_text(json.dumps(row), encoding="utf-8")
        result = load_coverage(root, registry, [{"id": "orderbook", "artifact": "node115"}])
        totals = result["data_totals"]["node115"]
        print("load_coverage", totals)
        report = json.loads((root/REPORT).read_text(encoding="utf-8"))
        metrics = report["metrics"]
        require(all(r["raw_equal"] and not r["relocation_bytes"] for r in result["data_windows"])
                and metrics["objects"] == totals["windows"]
                and metrics["bytes"] == totals["bytes"]
                and report["payload_sha256"] == pins[PAYLOAD], "coverage discrepancy")
        print("pins", json.dumps(pins, sort_keys=True))


if __name__ == "__main__":
    main()
