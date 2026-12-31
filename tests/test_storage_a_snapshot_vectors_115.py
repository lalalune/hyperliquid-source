"""Static #115 snapshot cleanup comparisons and destination controls."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-a-snapshot-vectors"
spec = importlib.util.spec_from_file_location("snapshot_vectors_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

history_spec = importlib.util.spec_from_file_location(
    "storage_vector_history", ROOT / "research/work-items/RE-009-i3910-vector-link/historical.py")
history = importlib.util.module_from_spec(history_spec)
history_spec.loader.exec_module(history)


class SnapshotVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.excerpts = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)

    def test_census(self):
        rows = v.census(self.report["builds"], self.excerpts)
        self.assertEqual(rows, self.report["records"])
        self.assertEqual(v.shard(rows), history.original(v.SHARD))
        self.assertEqual([sum(r["key"] == k for r in rows) for k in ("200", "208")], [7, 7])
        self.assertEqual(self.report["bindings"], json.loads(json.dumps(v.BINDINGS, sort_keys=True)))
        for key, build in self.report["builds"].items():
            data = self.excerpts[build["source_offset"]:][:build["length"]]
            for field in build["relocations"]:
                self.assertEqual(v.rel32(data, build["source_va"], field["offset"]),
                                 field["source_address"])

    def test_corrupt_each_byte_including_calls_and_got(self):
        for row in self.report["records"]:
            start = row["start"]
            build = self.report["builds"][row["key"]]
            source = self.excerpts[build["source_offset"]:][:build["length"]]
            body = bytearray(self.target.read(".text", start, len(source)))
            for index in range(len(body)):
                body[index] ^= 1
                with self.assertRaises((ValueError, KeyError)):
                    v.qualify(self.target, start, body, source, build)
                body[index] ^= 1

    def test_wrong_got_pointee_and_lsda(self):
        start = 0x24AB350
        build = self.report["builds"]["200"]
        source = self.excerpts[:202]
        body = self.target.read(".text", start, 202)
        slot = 0x64DF4A0
        saved = self.target.got[slot]
        try:
            self.target.got[slot] = self.target.got[0x64DF4C0]
            with self.assertRaisesRegex(ValueError, "destination"):
                v.qualify(self.target, start, body, source, build)
        finally:
            self.target.got[slot] = saved
        bad = dict(build, metadata=dict(build["metadata"], lsda=""))
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.qualify(self.target, start, body, source, bad)
