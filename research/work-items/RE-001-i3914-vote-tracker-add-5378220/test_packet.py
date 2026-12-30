"""Offline checks of the committed body: python3 -m unittest <this file>. The node is parsed, never run."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('vote_tracker_add_check', HERE / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = check.hsa.Target()
        cls.want = cls.target.at(check.START, check.END - check.START)
        cls.doc = json.loads((HERE / 'records.json').read_text())
        cls.code = (HERE / 'body.bin').read_bytes()

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'check.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base-types/Cargo.toml', 'harness/base-types/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/action.rs', 'harness/src/main.rs', 'harness/src/vl1.rs', 'offline.log', 'records.json', 'test_packet.py'])
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_record(self):
        record = self.doc['records'][0]
        self.assertEqual(self.target.ends[check.START], check.END)
        self.assertEqual(record['source_body_sha256'], hashlib.sha256(self.code).hexdigest())
        self.assertEqual(record['comparison'], check.comparison(self.want, self.code))
        self.assertNotEqual(len(self.code), len(self.want), 'an equal extent needs a byte comparison instead')

    def test_shape_is_equal_and_can_fail(self):
        self.assertEqual(check.shape(self.want), check.shape(self.code))
        first = (check.ITEMS / 'RE-010-node115-vote-tracker-add-5378220/body.bin').read_bytes()
        self.assertNotEqual(check.shape(self.want), check.shape(first))

    def test_observations(self):
        seen = check.observations(self.target)
        self.assertEqual(seen, self.doc['observations'])
        self.assertIn('mov edx, 0x130', seen['result']['before'])
        self.assertEqual((seen['result']['calls'], seen['digest_move']['calls']), ('memcpy', 'memcpy'))

    def test_no_registry_dependency(self):
        self.assertNotIn('registry+', (HERE / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
