"""Recompare a chosen set of registry rows with tools/byte_progress.py.

A component's registry windows include other packets' recorded near misses, so
"every window of the component is relocation-qualified" is not a statement about
one packet. This reruns the comparison for exactly the rows a packet answers for.
"""
import json
import sys
import tempfile
from pathlib import Path


def unqualified(root, registry, rows, evidence=None):
    """Ids among rows whose stored body differs from node #115 outside relocations."""
    root = Path(root).resolve()
    sys.path.insert(0, str(root / "tools"))
    import byte_progress as bp

    if not rows:
        raise AssertionError("no rows to compare")
    if len({row["id"] for row in rows}) != len(rows):
        raise AssertionError("duplicate row ids to compare")
    pinned = {**registry["evidence_sha256"], **(evidence or {})}
    used = {}

    def collect(value):
        if isinstance(value, str) and value in pinned:
            used[value] = pinned[value]
        elif isinstance(value, dict):
            for v in value.values():
                collect(v)
        elif isinstance(value, list):
            for v in value:
                collect(v)

    collect(rows)
    scoped = {k: v for k, v in registry.items() if k not in ("shards", "data_windows")}
    scoped.update(windows=rows, evidence_sha256=used)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    stage = root / "work"
    stage.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=stage, encoding="utf-8") as f:
        json.dump(scoped, f)
        f.flush()
        coverage = bp.load_coverage(root, str(Path(f.name).relative_to(root)), components)
        # load_coverage reports extent-mismatch rows separately from windows,
        # each with relocation_qualified False; they are still requested rows.
        found = coverage["windows"] + coverage.get("extent_mismatches", [])
    if len(found) != len(rows) or {w["id"] for w in found} != {w["id"] for w in rows}:
        raise AssertionError("coverage does not list the requested rows")
    return sorted(w["id"] for w in found if not w["relocation_qualified"])
