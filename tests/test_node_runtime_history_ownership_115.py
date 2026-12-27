"""Trace #115 execution history copy and release behavior on synthetic rows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-history-ownership"
spec = importlib.util.spec_from_file_location("history_ownership", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "requires node #115")
class HistoryOwnership(unittest.TestCase):
    def test_capture(self):
        report = v.measure()
        events = report.pop("events")
        self.assertEqual(report, json.loads((PACKET / "sites.json").read_bytes()))
        self.assertEqual(events, [json.loads(s) for s in (PACKET / "events.jsonl").read_bytes().splitlines()])
        self.assertEqual(len(events), 41)
        self.assertEqual(events[3], [9, 9, -9, 5, 5, -5])
        self.assertEqual(events[4], [6, -6, 11, 12, -12, 7])

    def test_lost_temporary_marker(self):
        with patch.object(v, "MARK", 0):
            with self.assertRaisesRegex(ValueError, "copy and eviction confused"):
                v.measure()

    def test_delayed_release(self):
        trace = v.Trace(v.x.load_image())
        trace.events = [11, 12]
        with self.assertRaisesRegex(ValueError, "copy released late"):
            trace.release(11 | v.MARK, True)

    def test_eviction_cannot_drop_an_occupied_copy(self):
        trace = v.Trace(v.x.load_image())
        trace.events = [9]
        with self.assertRaisesRegex(ValueError, "copy and eviction confused"):
            trace.release(9 | v.MARK, False)



class PacketManifest(unittest.TestCase):
    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
