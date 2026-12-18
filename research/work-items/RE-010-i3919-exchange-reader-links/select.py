"""Freeze the registry entries this packet links (run once, before extract.py; writes previous.json).

Picks exchange windows of node #115 whose evidence is one of the RE-002 reader packets below and that still
carry relocation fields. Reads the registry only, never the target.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKETS = ("elf-rmp-message-readers", "elf-json-struct-readers", "elf-rmp-action-readers",
           "elf-rmp-struct-readers", "serde-family-b")


def main():
    wanted = {f"research/work-items/RE-002-node115-{p}/" for p in PACKETS}
    windows = [w for w in byte_progress.load_registry(ROOT)["windows"]
               if w.get("target") == "node115" and w.get("component") == "exchange" and w.get("relocations")
               and any(w.get("evidence", "").startswith(p) for p in wanted)]
    windows.sort(key=lambda w: w["start"])
    (HERE / "previous.json").write_text(json.dumps({"schema_version": 1, "windows": windows},
                                                   separators=(",", ":"), ensure_ascii=False) + "\n")
    print("frozen", len(windows), "windows,", sum(w["end"] - w["start"] for w in windows), "bytes")


if __name__ == "__main__":
    main()
