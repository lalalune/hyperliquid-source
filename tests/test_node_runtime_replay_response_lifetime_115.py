"""Compare response ownership at the replay worker's archive and channel boundaries."""
import hashlib
from collections import Counter
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-replay-response-lifetime"
spec = importlib.util.spec_from_file_location("response_lifetime", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "requires node #115")
class ReplayResponses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.x.load_image()

    def test_both_release_sites_before_handoff(self):
        result = v.measure(self.image)
        cases = result.pop("cases")
        self.assertEqual(result, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(cases, [json.loads(line) for line in
                                 (PACKET / "cases.jsonl").read_bytes().splitlines()])
        self.assertEqual(len(cases), 64)
        self.assertEqual(Counter(c[2] for c in cases), {0: 32, 1: 16, 2: 16})
        for cap, length, tag, height, closed, pause, trace, releases in cases:
            with self.subTest(cap=cap, length=length, tag=tag, height=height, closed=closed, pause=pause):
                self.assertEqual("H" in trace, height == 11)
                self.assertEqual("S" in trace, not closed)
                self.assertEqual("W" in trace, pause)
                self.assertEqual(releases[0], "local" if tag else "archive")
                self.assertEqual(len(releases), 1 + 3 * length + bool(cap))

    def test_capacity_multiplier_on_each_owner(self):
        # imul rsi, rax, 0x38 in the local cleanup and the full archive destructor.
        for pc in (v.WORKER + 0x1810, v.ARCHIVE_DROP + 0xAE):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(self.image.blob[self.image.offset(pc)], 56)
                with self.assertRaisesRegex(ValueError, "release sequence"):
                    v.measure(self.image, {pc: 55})

    def test_writer_and_worker_fields(self):
        for pc, old, new, message in (
            (v.WRITER + 0x20F, 0xC8, 0xC0, "writer response header"),
            (0x4FCB89A, 0x94, 0x95, "worker height and pause"),
            (v.WORKER + 0x874, 0x88, 0x80, "timing handoff"),
        ):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(self.image.blob[self.image.offset(pc)], old)
                with self.assertRaisesRegex(ValueError, message):
                    v.measure(self.image, {pc: new})

    def test_nested_stride(self):
        pc = v.RESPONSE_DROP + 0x4B
        self.assertEqual(self.image.blob[self.image.offset(pc)], 64)
        with self.assertRaisesRegex(ValueError, "outcome stride"):
            v.measure(self.image, {pc: 63})



class PacketManifest(unittest.TestCase):
    def test_packet_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
