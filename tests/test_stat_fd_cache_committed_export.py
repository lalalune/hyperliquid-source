"""Regression tests for the stat-fd-cache committed export check (#53108).

The verifier reproduced admit-or-close.objdump.txt into --output but never
compared it with the committed copy. These tests pin the new
check_committed_export() branch without needing the node #115 binary or GNU
objdump.
"""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-stat-fd-cache"
EXPORT = "admit-or-close.objdump.txt"


def load_verify():
    spec = importlib.util.spec_from_file_location("stat_fd_cache_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StatFdCacheCommittedExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load_verify()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.packet = base / "packet"
        self.out = base / "out"
        self.packet.mkdir()
        self.out.mkdir()

    def write_export(self, directory, text):
        (directory / EXPORT).write_text(text, encoding="utf-8", newline="\n")

    def write_manifest(self, digest):
        (self.packet / "MANIFEST.sha256").write_text(
            f"{digest}  {EXPORT}\n", encoding="utf-8", newline="\n"
        )

    def test_matching_committed_export_passes(self):
        text = "  401000:\t90\tnop\n"
        self.write_export(self.packet, text)
        self.write_export(self.out, text)
        self.write_manifest(hashlib.sha256(text.encode("utf-8")).hexdigest())
        self.verify.check_committed_export(self.packet, self.out)

    def test_modified_committed_export_is_rejected(self):
        produced = "  401000:\t90\tnop\n"
        committed = "  401000:\tcc\tint3\n"
        self.write_export(self.packet, committed)
        self.write_export(self.out, produced)
        self.write_manifest(hashlib.sha256(committed.encode("utf-8")).hexdigest())
        with self.assertRaisesRegex(
            ValueError,
            r"committed admit-or-close\.objdump\.txt differs from the reproduced export",
        ):
            self.verify.check_committed_export(self.packet, self.out)

    def test_manifest_digest_for_committed_export_is_enforced(self):
        text = "  401000:\t90\tnop\n"
        self.write_export(self.packet, text)
        self.write_export(self.out, text)
        self.write_manifest("0" * 64)
        with self.assertRaisesRegex(
            ValueError,
            r"committed admit-or-close\.objdump\.txt manifest digest",
        ):
            self.verify.check_committed_export(self.packet, self.out)

    def test_committed_packet_matches_its_manifest(self):
        committed = (PACKET / EXPORT).read_text(encoding="utf-8")
        rows = dict(
            line.split("  ", 1)[::-1]
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        )
        self.assertEqual(
            rows.get(EXPORT),
            hashlib.sha256(committed.encode("utf-8")).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
