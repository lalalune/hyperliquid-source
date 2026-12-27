"""Independent controls for the two ABCI class-value layouts."""
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-class-value-placement"
spec = importlib.util.spec_from_file_location("class_value_link", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ObjectControls(unittest.TestCase):
    def test_shifted_layout(self):
        first, second = v.load()
        changes = v.layout(first[1], second[1])
        self.assertEqual(sum(r["kind"] == "immediate" for r in changes), 2)
        bad = bytearray(second[1])
        bad[changes[-1]["offset"]] ^= 1
        with self.assertRaisesRegex(ValueError, "layout delta"):
            v.layout(first[1], bytes(bad))

    def test_ambiguous_or_missing_table(self):
        arms = (43, 1127, 852, 1051, 640)
        def table(addr):
            return struct.pack("<5i", *(0x1000 + x - addr for x in arms))
        self.assertEqual(v.find_table(table(0), 0, 0x1000, arms), 0)
        for raw in (table(0) + table(20), table(0)[:-4]):
            with self.assertRaisesRegex(ValueError, "absent or ambiguous"):
                v.find_table(raw, 0, 0x1000, arms)

    def test_wrong_peer(self):
        first, second = v.load()
        with self.assertRaisesRegex(ValueError, "pair"):
            v.predict(first, first, first[1], b"", 0)
        other = (second[0], second[1], second[2][:-1])
        with self.assertRaisesRegex(ValueError, "correspondence"):
            v.predict(first, other, second[1], b"", 0)

    def test_registry(self):
        shard = ROOT / "research/byte-windows/api7-abci-match-1226.json"
        rows = v.json.loads(shard.read_bytes())["windows"]
        output = (PACKET / "linked.bin").read_bytes()
        for start, raw, fields in v.load():
            row, = [w for w in rows if w["start"] == start]
            self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], v.digest(raw))
            self.assertTrue(row["prior_candidate"]["relocations"])
            self.assertFalse(row["relocations"])
            pos = row["source"]["offset"]
            self.assertEqual(v.digest(output[pos:pos+v.SIZE]), row["target_body_sha256"])


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class PeerControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        section = cls.image.secs[".rodata"]
        at = section["offset"]
        cls.ro = cls.image.data[at:at+section["size"]]
        cls.addr = section["address"]

    def test_replay(self):
        data, report = v.calculate(self.image)
        self.assertEqual(data, (PACKET / "linked.bin").read_bytes())
        self.assertEqual(report, v.json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual([r["raw_before"] for r in report["records"]], [2042, 2045])

    def test_only_peer_supplied(self):
        cases = v.load()
        for i, case in enumerate(cases):
            other = cases[1-i]
            body = bytearray(self.image.body(other[0], v.SIZE))
            linked, _ = v.predict(case, other, body, self.ro, self.addr)
            self.assertEqual(linked, self.image.body(case[0], v.SIZE))
            body[114] ^= 1
            changed, _ = v.predict(case, other, body, self.ro, self.addr)
            self.assertNotEqual(linked, changed)

    def test_static_alias(self):
        first, second = v.load()
        body = bytearray(self.image.body(second[0], v.SIZE))
        body[123] ^= 1
        with self.assertRaisesRegex(ValueError, "shared static"):
            v.predict(first, second, body, self.ro, self.addr)


if __name__ == "__main__":
    unittest.main()
