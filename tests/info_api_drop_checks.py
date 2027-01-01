"""Cross-check the #115 Info API cleanup records against the current and earlier owners."""
import functools
import hashlib
import json
import sys
from pathlib import Path

from registry_history import packet_row

ROOT = Path(__file__).resolve().parents[1]


def _loads_unique(data):
    """Parse JSON, refusing duplicate object keys instead of keeping the last."""
    def hook(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key!r}")
            obj[key] = value
        return obj
    return json.loads(data, object_pairs_hook=hook)


WORK = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
try:
    from byte_progress import compare, load_registry
    from elf_index import sections
finally:
    sys.path.pop(0)


@functools.lru_cache(maxsize=1)
def windows():
    return load_registry(ROOT)["windows"]


def check_owner(case, packet, row, owner_id, source_packet, offset, record_index,
                *, evidence=None, core=False):
    """A replacement must use the same complete body, extent and relocation fields."""
    start, end = row["start"], row["end"]
    window, = [w for w in windows() if w["target"] == "node115" and start < w["end"] and w["start"] < end]
    case.assertEqual((window["id"], window["start"], window["end"]), (owner_id, start, end))
    case.assertEqual((window["component"], window.get("dependency")),
                     ("foundation", "rust-core") if core else ("info-api", None))
    case.assertEqual(window["target_body_sha256"], row["target_sha256"])
    refs = WORK / (evidence or f"{source_packet}/records.json")
    window = packet_row(case, window, refs.parent.name, history=True)

    src = window["source"]
    path = WORK / source_packet / "bodies.bin"
    case.assertEqual((ROOT / src["path"], src["offset"], src["encoding"],
                      src.get("length", end - start)),
                     (path, offset, "binary", end - start))
    body = path.read_bytes()[offset:offset + end - start]
    begin = row["source_offset"]
    case.assertEqual(body, (packet / "bodies.bin").read_bytes()[begin:begin + end - start])
    case.assertEqual(hashlib.sha256(body).hexdigest(), row["source_body_sha256"])
    case.assertEqual(src["body_sha256"], row["source_body_sha256"])

    case.assertEqual(ROOT / window["evidence"], refs)
    case.assertEqual(window["relocations"], {"path": str(refs.relative_to(ROOT)),
                                             "pointer": ["records", record_index, "relocations"]})
    live = _loads_unique(refs.read_bytes())["records"][record_index]
    for key in ("start", "end", "source_body_sha256", "relocations"):
        case.assertEqual(live[key], row[key], key)
    case.assertEqual(live["source_offset"], offset)
    return window


def check_failed_candidate(case, row, archive, index):
    """Replay the original rejected census even if its row has left the registry."""
    path = WORK / archive
    original = _loads_unique((path / "census.json").read_bytes())["records"][index]
    for key in ("id", "start", "end"):
        case.assertEqual(original[key], row[key])
    case.assertFalse(original["relocation_qualified"])
    case.assertEqual(original["target_body_sha256"], row["target_sha256"])
    size = row["end"] - row["start"]
    offset = original["source_offset"]
    source = (path / "bodies.bin").read_bytes()[offset:offset + size]
    case.assertEqual(hashlib.sha256(source).hexdigest(), original["source_body_sha256"])
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    text, = [s for s in sections(image) if s["name"] == ".text"]
    pos = text["offset"] + row["start"] - text["address"]
    target = image[pos:pos + size]
    case.assertEqual(hashlib.sha256(target).hexdigest(), row["target_sha256"])
    result = compare(source, target, original["relocations"])
    for key in ("raw_equal_bytes", "equal_non_relocation_bytes", "relocation_qualified"):
        case.assertEqual(result[key], original[key], key)
    return original
