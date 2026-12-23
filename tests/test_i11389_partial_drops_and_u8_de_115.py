import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET = REPO_ROOT / "research/work-items/RE-002-i11389-partial-drops-and-u8-de"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11389_partial_drops_u8_de_verify",
        PACKET / "verify.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestI11389PartialDropsAndU8De115(unittest.TestCase):
    def test_manifest_digests(self):
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_verify_all_and_controls(self):
        mod = _load_verifier()
        res = mod.verify_all()
        self.assertEqual(res["windows"], 4)
        self.assertEqual(res["total_bytes"], 495)
        self.assertEqual(res["raw_equal_bytes"], 420)
        self.assertEqual(res["non_relocation_bytes"], 419)
        self.assertEqual(res["relocations"], 19)
        self.assertEqual(res["bit_flip_controls"], 419)
        self.assertEqual(res["reloc_drop_controls"], 19)

    def test_prior_candidates_preserved(self):
        reg = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
        by_id = {w["id"]: w for w in reg["windows"]}
        for wid in [
            "node115-i3929-hse2-29e9a40",
            "node115-i3929-hse2-29e9260",
            "node115-i3929-hse2-36e0eb0",
        ]:
            self.assertIn(wid, by_id)
            self.assertIn("prior_candidate", by_id[wid])
            self.assertEqual(
                by_id[wid]["evidence"],
                "research/work-items/RE-002-i11389-partial-drops-and-u8-de/records.json",
            )
        # 0x3b6a760 already updated on origin/main; verify untouched with prior_candidate preserved
        self.assertIn("node115-i3929-hse3-3b6a760", by_id)
        self.assertIn("prior_candidate", by_id["node115-i3929-hse3-3b6a760"])


if __name__ == "__main__":
    unittest.main()
