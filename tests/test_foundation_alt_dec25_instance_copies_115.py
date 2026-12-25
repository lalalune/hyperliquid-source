"Offline checks of RE-001-node115-alt-dec25-instance-copies."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec25-instance-copies"
spec = importlib.util.spec_from_file_location("alt_dec25_instance_copies", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec25InstanceCopies(unittest.TestCase):
    def test_replay_shard_and_controls(self):
        image = verify.lib.Image()
        bodies, rows, windows = verify.build(image)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), bodies)
        records, shard = verify.dump(rows, windows)
        self.assertEqual((PACKET / "records.json").read_text(), records)
        self.assertEqual(json.loads(verify.SHARD.read_text()), json.loads(shard))
        self.assertEqual([(r["end"] - r["start"], r["raw_equal_bytes"]) for r in rows], [(735, 711), (1522, 1513)])
        self.assertEqual(verify.controls(image, bodies, rows), 2097)


if __name__ == "__main__":
    unittest.main()
