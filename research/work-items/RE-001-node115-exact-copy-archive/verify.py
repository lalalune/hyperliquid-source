#!/usr/bin/env python3
"""Recheck the archived #115 copies here, and every archived row that still points into the live copy tables."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from packet_files import replaced  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
LIVE = "research/work-items/RE-001-node115-exact-copy-registration/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archived(registry):
    """Every row kept below a registered row, at any depth."""
    for window in registry["windows"]:
        row = replaced(window)
        while row:
            yield window, row
            row = replaced(row)


def stale(registry, tables, bodies):
    """Archived rows whose numeric record index or body slice no longer belongs to their function.

    A rerun can also put a record for another body of the function at the same index, so the body digests must agree."""
    bad = []
    for window, row in archived(registry):
        ref = row.get("relocations")
        if not isinstance(ref, dict) or not ref["path"].startswith((LIVE, REL + "/")):
            continue
        records, index = tables(ref["path"]), ref["pointer"][1]
        source = row["source"]
        size = row["end"] - row["start"]
        ok = index < len(records) and all(records[index][k] == row[k] for k in ("start", "end"))
        ok = ok and records[index]["source_body_sha256"] == source["body_sha256"]
        if ok and source["encoding"] == "binary":
            ok = sha(bodies(source["path"])[source["offset"]:source["offset"] + size]) == source["body_sha256"]
        if not ok:
            bad.append(window["id"])
    return bad


def check(node, blob, doc):
    if sha(node) != TARGET or doc["target_sha256"] != TARGET or sha(blob) != doc["bodies_sha256"]:
        raise ValueError("input digest")
    text = next(s for s in sections(node) if s["name"] == ".text")
    shift = text["offset"] - text["address"]
    size = raw = 0
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
        code = node[r["start"] + shift:r["end"] + shift]
        if (sha(body), sha(code)) != (r["source_body_sha256"], r["target_body_sha256"]):
            raise ValueError(f"{r['id']}: body digest")
        # A field marked filled_in_source has the operand of the source window; an empty one belongs to another body's record.
        if any(x.get("filled_in_source") and not any(body[x["offset"]:x["offset"] + 4]) for x in r["relocations"]):
            raise ValueError(f"{r['id']}: empty field marked filled_in_source")
        result = compare(body, code, r["relocations"])
        if not result["relocation_qualified"] or result["raw_equal_bytes"] != r["raw_equal_bytes"]:
            raise ValueError(f"{r['id']}: comparison")
        size += len(body)
        raw += result["raw_equal_bytes"]
    return len(doc["records"]), size, raw


EXPECTED_OFFLINE_LOG_EXACT = ['24 archived copies, 7399 bytes, 7170 raw-equal, 0 other differences', 'every archived copy resolves to its own record and body']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    registry = load_registry(ROOT)
    doc = json.loads((HERE / "records.json").read_text())
    print("%d archived copies, %d bytes, %d raw-equal, 0 other differences"
          % check((ROOT / "artifacts/node/115/hl-node").read_bytes(), (HERE / "bodies.bin").read_bytes(), doc))
    cache, files = {}, {}

    def tables(path):
        if path not in cache:
            cache[path] = json.loads((ROOT / path).read_text())["records"]
        return cache[path]

    def bodies(path):
        if path not in files:
            files[path] = (ROOT / path).read_bytes()
        return files[path]

    bad = stale(registry, tables, bodies)
    if bad:
        raise SystemExit("archived rows with a stale record or body: " + ", ".join(bad))
    print("every archived copy resolves to its own record and body")


if __name__ == "__main__":
    main()
