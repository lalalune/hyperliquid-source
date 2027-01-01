"""RE-005 #3912. Check both node #115 signature paths without a compiler."""
import copy
import csv
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3912-signature-rmp-callees"
sys.path.insert(0, str(HERE))
import signature_pairs as pairs
from signature_replay import ENTRIES, SHA, SUCCESS, TARGET, Writer, model


class SignatureWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = Writer(model.load_image(TARGET, SHA))
        cls.rows = pairs.check_packet(cls.node.image)

    def test_distinct_sources_and_bindings(self):
        for kind, row in self.rows.items():
            body = bytes.fromhex((HERE / (kind + ".hex")).read_text())
            other = "sequence" if kind == "collection" else "collection"
            with self.assertRaises(ValueError):
                pairs.check_record(self.node.image, other, row, body)
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 345)
            self.assertFalse(row["comparison"]["raw_equal"])
            for idx in range(len(row["edges"])):
                broken = copy.deepcopy(row)
                broken["edges"][idx]["target"] += 8
                with self.assertRaisesRegex(ValueError, "call or key binding"):
                    pairs.check_record(self.node.image, kind, broken, body)
            target = pairs.extent(self.node.image, ENTRIES[kind])
            mask = {x for r in row["relocations"] for x in range(r["offset"], r["offset"] + 4)}
            for i in set(range(389)) - mask:
                corrupted = bytearray(body)
                corrupted[i] ^= 1
                self.assertFalse(pairs.compare(corrupted, target, row["relocations"])["relocation_qualified"])

    def test_every_recovery_byte(self):
        seen = set()
        with (HERE / "vectors.tsv").open() as f:
            for named, record, wire in list(csv.reader(f, delimiter="\t", strict=True))[1:]:
                data = bytes.fromhex(record)
                self.assertEqual(len(data), 65)
                seen.add((int(named), data[-1]))
                for entry in ENTRIES.values():
                    observed = self.node.run(entry, [data], int(named), 160)
                    self.assertEqual(observed, (bytes.fromhex(wire), (SUCCESS,), 160, []))
        self.assertEqual(seen, {(i, v) for i in range(2) for v in range(256)})

    def test_growth_and_error_discriminants(self):
        with (HERE / "growth.tsv").open() as f:
            rows = list(csv.reader(f, delimiter="\t", strict=True))[1:]
        self.assertEqual(len(rows), 602)
        for named, record, cap, fail, human, status, endcap, requests, prefix in rows:
            data = bytes.fromhex(record)
            for entry in ENTRIES.values():
                wire, result, after, history = self.node.run(
                    entry, [data], int(named), int(cap), int(fail), human=int(human))
                self.assertEqual(wire.hex() or "-", prefix)
                self.assertEqual(tuple(int(x, 16) for x in status.split(",")), result)
                self.assertEqual(after, int(endcap))
                self.assertEqual(",".join(f"{n}:{s}" for n, s in history), requests)


if __name__ == "__main__":
    unittest.main()
