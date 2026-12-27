import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3907-serialization-upper-dep-closure-w2"
TARGET = ROOT / "artifacts/node/115/hl-node"


def load_verifier():
    spec = importlib.util.spec_from_file_location("re005_upper_dep_w2_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerializationUpperDepClosureW2Tests(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3907-serialization-upper-dep-closure-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'placed_code.bin', 'placed_data.bin', 'records.json', 'unplaced_code.bin', 'verify.py'])
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 7)
        for line in lines:
            expected, fname = line.split(None, 1)
            actual = hashlib.sha256((PACKET / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"manifest digest mismatch for {fname}")

    def test_registry_shards(self):
        bw = json.loads((ROOT / "research/byte-windows/serialization-i3907-upper-dep-w2.json").read_text())
        self.assertEqual(len(bw["windows"]), 1)
        w = bw["windows"][0]
        self.assertEqual((w["id"], w["start"], w["end"], w["component"], w["dependency"]),
                         ("node115-re005-peer-rows-52014f0", 0x52014F0, 0x5201839, "serialization", "vendored-crates"))
        self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
        self.assertIn("prior_candidate", w)

        dw = json.loads((ROOT / "research/data-windows/serialization-upper-dep-w2.json").read_text())
        self.assertEqual(len(dw["data_windows"]), 2)
        self.assertEqual([(d["address"], d["size"], d["dependency"]) for d in dw["data_windows"]],
                         [(0x928918, 16, "vendored-crates"),
                          (0x64A1E28, 24, "vendored-crates")])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_static_verify_and_byte_mutations(self):
        mod = load_verifier()
        img = mod.TargetImage()
        rec = json.loads((PACKET / "records.json").read_text())
        unplaced = (PACKET / "unplaced_code.bin").read_bytes()
        placed_code = (PACKET / "placed_code.bin").read_bytes()
        placed_data = (PACKET / "placed_data.bin").read_bytes()

        mod.verify_all(img, unplaced, placed_code, placed_data, rec)

        for i in range(len(placed_code)):
            mut = bytearray(placed_code)
            mut[i] ^= 1
            with self.assertRaises(AssertionError, msg=f"placed_code byte {i} mutation accepted"):
                mod.verify_all(img, unplaced, bytes(mut), placed_data, rec)

        for i in range(len(placed_data)):
            mut = bytearray(placed_data)
            mut[i] ^= 1
            with self.assertRaises(AssertionError, msg=f"placed_data byte {i} mutation accepted"):
                mod.verify_all(img, unplaced, placed_code, bytes(mut), rec)

        bad_rec = copy.deepcopy(rec)
        bad_rec["data"][0]["fn_relative_offsets"][0], bad_rec["data"][0]["fn_relative_offsets"][1] = (
            bad_rec["data"][0]["fn_relative_offsets"][1], bad_rec["data"][0]["fn_relative_offsets"][0]
        )
        with self.assertRaises(AssertionError):
            mod.verify_all(img, unplaced, placed_code, placed_data, bad_rec)

        bad_unplaced = bytearray(unplaced)
        bad_unplaced[45] ^= 1
        with self.assertRaises(AssertionError):
            mod.verify_all(img, bytes(bad_unplaced), placed_code, placed_data, rec)


if __name__ == "__main__":
    unittest.main()
