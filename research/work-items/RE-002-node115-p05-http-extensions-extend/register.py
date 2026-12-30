#!/usr/bin/env python3
"""Add the shard and evidence digests of this packet to research/byte-windows.json."""
import hashlib, json
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]; REG = ROOT / "research/byte-windows.json"
raw = REG.read_text(encoding="utf-8"); reg = json.loads(raw); shard = "research/byte-windows/dep-rust-core-p05-http-extensions-extend.json"
for name in ("bodies.bin", "census.json"):
    reg["evidence_sha256"][(HERE / name).relative_to(ROOT).as_posix()] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
if shard not in reg["shards"]: reg["shards"].append(shard)
indent = len(raw.split("\n", 2)[1]) - len(raw.split("\n", 2)[1].lstrip()) if raw.count("\n") > 2 else None
REG.write_text(json.dumps(reg, indent=indent, separators=None if indent else (",", ":")) + ("\n" if raw.endswith("\n") else ""), encoding="utf-8")
