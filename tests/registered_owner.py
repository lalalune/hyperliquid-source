"""Find the registry row that owns a packet's window.

Merges and later packets sometimes keep another packet's row for the same
function and empty the earlier shard. A packet window still counts as
registered when exactly one node #115 window covers it, over the same
complete extent and, when the packet records one, the same target body.
"""
import sys
from pathlib import Path


def registry_windows(root):
    sys.path.insert(0, str(Path(root) / "tools"))
    from byte_progress import load_registry
    return [w for w in load_registry(root)["windows"] if w["target"] == "node115"]


def owner(windows, start, end, body=None):
    if type(start) is not int or type(end) is not int or not 0 <= start < end:
        raise AssertionError("window must be exact ints with 0 <= start < end: %r..%r" % (start, end))
    hits = [w for w in windows if w["start"] < end and start < w["end"]]
    if len(hits) != 1:
        raise AssertionError("%#x..%#x registered %d times: %r" % (start, end, len(hits), [w["id"] for w in hits]))
    hit = hits[0]
    if (hit["start"], hit["end"]) != (start, end):
        raise AssertionError("%#x..%#x covered by %s over %#x..%#x" % (start, end, hit["id"], hit["start"], hit["end"]))
    if body is not None and hit["target_body_sha256"] != body:
        raise AssertionError("%#x..%#x: %s has another target body" % (start, end, hit["id"]))
    return hit
