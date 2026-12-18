"""Controls for the two #115 unwind ledgers and object-position observations."""
import copy
import json
import unittest

import padding_positions as packet


class Positions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = packet.unwind.load_target()
        cls.rows = packet.classify(cls.target)

    def test_scope(self):
        self.assertEqual(packet.check(self.target), {
            "padding_rows": 302,
            "direct_rebuild_rows": 5,
            "directions": {"node-padded": 50, "rebuild-padded": 252},
        })

    def test_record_directions_and_damage(self):
        for row in self.rows:
            self.assertEqual(packet.classify_one(self.target, dict(row, record=row["candidate_record"])), row)
            frame = self.target.frame(int(row["start"], 16))
            for digest in (packet.compare.digest(frame),
                           packet.compare.digest(dict(frame, cfa=frame["cfa"] + b"\x01\0\0\0"))):
                with self.assertRaisesRegex(ValueError, "candidate record hash"):
                    packet.classify_one(self.target, dict(row, record=digest))

    def test_selection_and_object_position(self):
        for name, groups in (("rebuilds.json", packet.SELECTED), ("sv1.json", packet.SV1)):
            data = json.loads((packet.HERE / name).read_text())
            packet.check_rebuilds(self.rows, data, groups)
            for i, row in enumerate(data["rows"]):
                for field in ("node_fde_va", "rebuild_fde_section_offset", "rebuild_cfa_bytes",
                              "node_cfa_bytes", "harness", "rebuild_marked", "last_fde"):
                    bad = copy.deepcopy(data)
                    bad["rows"][i][field] ^= 1
                    with self.assertRaises(ValueError, msg=f'{row["start"]} {field}'):
                        packet.check_positions(self.rows, bad)
            for corrupt in (data["rows"][:-1], data["rows"] + data["rows"][:1]):
                with self.assertRaisesRegex(ValueError, "direct scope"):
                    packet.check_rebuilds(self.rows, dict(data, rows=corrupt), groups)

    def test_old_counterexample(self):
        old = packet.read_table(packet.HERE / "prior.tsv")
        data = json.loads((packet.HERE / "prior-rebuilds.json").read_text())
        self.assertEqual(data["missing"], [{"harness": 40, "starts": ["47510a0", "5cae530"]}])
        packet.check_positions(old, data)
        counter, = [r for r in data["rows"] if r["start"] == "5cf0700"]
        self.assertNotIn(counter["start"], {r["start"] for r in self.rows})
        self.assertTrue(counter["last_fde"])
        self.assertFalse(counter["rebuild_marked"])
        counter["rebuild_fde_section_offset"] += 4
        counter["rebuild_fde_offset_mod8"] ^= 4
        with self.assertRaisesRegex(ValueError, "alignment"):
            packet.check_positions(old, data)


if __name__ == "__main__":
    unittest.main()
