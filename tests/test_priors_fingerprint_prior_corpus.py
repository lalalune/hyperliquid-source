import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_prior_corpus as corpus  # noqa: E402


class PriorCorpusFingerprintTests(unittest.TestCase):
    def _root(self, td):
        root = pathlib.Path(td)
        packet = root / "research" / "work-items" / "pkt"
        packet.mkdir(parents=True)
        original = b'{"exhibits":[{"range":"0x1000..0x1010"}]}'
        (packet / "records.json").write_bytes(original)
        archive = root / corpus.ARCHIVE / "pkt"
        archive.mkdir(parents=True)
        (archive / "records.json").write_bytes(original)
        manifest = {
            "schema": 1,
            "target_sha256": "t" * 64,
            "records": [{
                "path": "research/work-items/pkt/records.json",
                "sha256": hashlib.sha256(original).hexdigest(),
            }],
        }
        raw = json.dumps(manifest).encode()
        manifest_path = root / corpus.MANIFEST
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_bytes(raw)
        corpus.MANIFEST_SHA256 = hashlib.sha256(raw).hexdigest()
        corpus.RECORD_COUNT = 1
        corpus.TARGET_SHA256 = "t" * 64
        return root, packet / "records.json"

    def test_same_size_mtime_preserved_edit_reauthenticates(self):
        with tempfile.TemporaryDirectory() as td:
            root, records = self._root(td)
            self.assertTrue(corpus.is_documented(root, 0x1000, 0x1010))
            stat = records.stat()
            # Same-size edit with the mtime restored (archive/checkout).
            records.write_bytes(b'{"exhibits":[{"range":"0x2000..0x2010"}]}')
            os.utime(records, ns=(stat.st_atime_ns, stat.st_mtime_ns))
            # The pinned bytes live in the archive; the tampered range
            # must not become documented via the in-process cache.
            self.assertFalse(corpus.is_documented(root, 0x2000, 0x2010))
            self.assertTrue(corpus.is_documented(root, 0x1000, 0x1010))

    def test_unchanged_is_stable(self):
        with tempfile.TemporaryDirectory() as td:
            root, _ = self._root(td)
            self.assertTrue(corpus.is_verified(root))
            self.assertTrue(corpus.is_documented(root, 0x1000, 0x1010))
            self.assertFalse(corpus.is_documented(root, 0x2000, 0x2010))


if __name__ == "__main__":
    unittest.main()
