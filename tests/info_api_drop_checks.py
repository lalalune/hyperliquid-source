"""Cross-check the #115 Info API cleanup records against the current and earlier owners."""
import functools
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
try:
    from byte_progress import compare, load_registry
    from elf_index import sections
finally:
    sys.path.pop(0)


def _exact_index(value, name):
    """Native file offsets / record indices are exact non-negative ints.

    bool (True == 1) and int subclasses must not alias a real offset or
    record, and a negative index must not wrap to the last record/byte.
    """
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative exact int")
    return value


@functools.lru_cache(maxsize=1)
def windows():
    return load_registry(ROOT)["windows"]


def check_owner(case, packet, row, owner_id, source_packet, offset, record_index,
                *, evidence=None, core=False):
    """A replacement must use the same complete body, extent and relocation fields."""
    _exact_index(offset, "offset")
    _exact_index(record_index, "record_index")
    start, end = row["start"], row["end"]
    window, = [w for w in windows() if w["target"] == "node115" and start < w["end"] and w["start"] < end]
    case.assertEqual((window["id"], window["start"], window["end"]), (owner_id, start, end))
    case.assertEqual((window["component"], window.get("dependency")),
                     ("foundation", "rust-core") if core else ("info-api", None))
    case.assertEqual(window["target_body_sha256"], row["target_sha256"])

    src = window["source"]
    path = WORK / source_packet / "bodies.bin"
    case.assertEqual((ROOT / src["path"], src["offset"], src["encoding"]), (path, offset, "binary"))
    body = path.read_bytes()[offset:offset + end - start]
    begin = row["source_offset"]
    case.assertEqual(body, (packet / "bodies.bin").read_bytes()[begin:begin + end - start])
    case.assertEqual(hashlib.sha256(body).hexdigest(), row["source_body_sha256"])
    case.assertEqual(src["body_sha256"], row["source_body_sha256"])

    refs = WORK / (evidence or f"{source_packet}/records.json")
    case.assertEqual(ROOT / window["evidence"], refs)
    case.assertEqual(window["relocations"], {"path": str(refs.relative_to(ROOT)),
                                             "pointer": ["records", record_index, "relocations"]})
    live = json.loads(refs.read_bytes())["records"][record_index]
    for key in ("start", "end", "source_body_sha256", "relocations"):
        case.assertEqual(live[key], row[key], key)
    case.assertEqual(live["source_offset"], offset)
    return window


def check_failed_candidate(case, row, archive, index):
    """Replay the original rejected census even if its row has left the registry."""
    _exact_index(index, "index")
    path = WORK / archive
    original = json.loads((path / "census.json").read_bytes())["records"][index]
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
