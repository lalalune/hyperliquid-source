"""RE-005 #3912. Independent placement and the live #115 multisig paths."""
import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3912-multisig-rmp-link"
sys.path.insert(0, str(HERE))
import multisig_placement as link
from signature_replay import SUCCESS, Writer
from writer_paths import capture


class MultiSigWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = link.model.load_image(link.TARGET, link.SHA)
        cls.report, cls.blob = link.analyze(cls.image)

    def test_placements(self):
        self.assertEqual(link.render(self.report), (HERE / "comparison.json").read_text(encoding='utf-8'))
        self.assertEqual(self.blob, bytes.fromhex((HERE / "placed.hex").read_text(encoding='utf-8')))
        self.assertEqual(len(self.blob), 1662)
        source = json.loads((HERE / "objects.json").read_bytes())
        raw = 0
        for name, row in self.report["records"].items():
            n = row["end"] - row["start"]
            raw += row["before"]["raw_equal_bytes"]
            self.assertEqual(row["after"]["raw_equal_bytes"], n)
            self.assertEqual(row["after"]["relocation_bytes"], 0)
            offsets = [f["offset"] for f in source[name]["fields"]]
            self.assertEqual(row["rejected_shifts"], offsets)
            self.assertEqual([r["offset"] for r in row["fields"]], offsets)
            mask = {o+i for o in offsets for i in range(4)}
            self.assertLessEqual(set(row["before"]["raw_difference_offsets"]), mask)
        self.assertEqual(raw, 1494)

    def test_parent_binding_and_conflicting_string_writers(self):
        anchors = self.report["anchors"]
        self.assertEqual(len(anchors["dispatch_arrays"]), 62)
        self.assertEqual(anchors["signature_parent"], 0x2272fc0)
        self.assertEqual(anchors["wrapper"], 0x419f340)
        self.assertEqual(len(anchors["mixed_string_calls"]["signature"]), 5)
        for candidate in anchors["mixed_string_calls"]["signature"].values():
            with self.assertRaisesRegex(ValueError, "disagreement"):
                link.consensus([addr for _, addr in candidate], "write_str")
        for start, end in link.INTERVALS:
            with self.assertRaisesRegex(ValueError, "held text"):
                link.read(self.image, end-1, 2)
            with self.assertRaisesRegex(ValueError, "held text"):
                link.read(self.image, start-1, 2)
        specs = json.loads((HERE / "objects.json").read_text(encoding='utf-8'))
        wrong = dict(anchors)
        wrong["writers"] = dict(anchors["writers"], signature=anchors["writers"]["multisig"])
        bad, _ = link.place("signature", specs["signature"], wrong)
        self.assertNotEqual(bad, self.blob[:389])

    def test_three_tagged_routes_and_bare_signing_path(self):
        files, probes = capture(self.image)
        self.assertEqual(probes, 3973)
        for path, text in files.items():
            self.assertEqual(text, (HERE / path).read_text(encoding='utf-8'))

    def test_original_signature_against_both_other_writers(self):
        # Prior vectors were produced independently at 0x46e1500 and 0x53d7120.
        earlier = HERE.with_name("RE-005-i3912-signature-rmp-callees")
        writer = Writer(self.image)
        start = link.START["signature"]
        with (earlier / "vectors.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(len(rows), 512)
        for row in rows:
            out = writer.run(start, [bytes.fromhex(row["record_hex"])], int(row["named"]), 160)
            self.assertEqual(out, (bytes.fromhex(row["encoded_hex"]), (SUCCESS,), 160, []))
        with (earlier / "growth.tsv").open() as f:
            cases = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(len(cases), 602)
        for row in cases:
            raw, status, cap, attempts = writer.run(
                start, [bytes.fromhex(row["record_hex"])], int(row["named"]),
                int(row["cap"]), int(row["fail"]), human=int(row["human"]))
            self.assertEqual(raw.hex() or "-", row["prefix_hex"])
            self.assertEqual(",".join(map(hex, status)), row["result_hex"])
            self.assertEqual(cap, int(row["capacity"]))
            self.assertEqual(",".join(f"{n}:{size}" for n, size in attempts), row["requests_at_len:size"])


if __name__ == "__main__":
    unittest.main()
