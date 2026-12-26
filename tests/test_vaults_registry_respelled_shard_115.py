import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vaults_registry_i3925 as vreg  # noqa: E402

SHARD = "research/byte-windows/fp-vaults.json"


class RespelledShardTest(unittest.TestCase):
    def test_upsert_accepts_respelled_listed_shard(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td).resolve()
            (root / "research" / "byte-windows").mkdir(parents=True)
            (root / "research" / "byte-windows.json").write_text(json.dumps(
                {"schema_version": 1, "shards": [SHARD], "windows": []}))
            (root / SHARD).write_text(json.dumps(
                {"schema_version": 1, "windows": []}))
            old_root = vreg.ROOT
            vreg.ROOT = root
            try:
                # Same file read_index already treats as the listed shard;
                # the fresh row must land there (and read back, idempotently).
                self.assertEqual(
                    vreg.upsert_windows(
                        [{"id": "a", "v": 1}],
                        shard="research/../research/byte-windows/fp-vaults.json"),
                    (0, 1))
                self.assertEqual(
                    vreg.upsert_windows(
                        [{"id": "a", "v": 1}],
                        shard="research/../research/byte-windows/fp-vaults.json"),
                    (1, 0))
            finally:
                vreg.ROOT = old_root
            windows = json.loads((root / SHARD).read_text())["windows"]
            self.assertEqual(windows, [{"id": "a", "v": 1}])


if __name__ == "__main__":
    unittest.main()
