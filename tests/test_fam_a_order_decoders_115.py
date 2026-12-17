"""Recheck the RE-008-fam-a-order-decoders packet against node #115 and its own registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-fam-a-order-decoders"


class TestFamAOrderDecoders115(unittest.TestCase):
    def test_manifest_and_local_paths(self):
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)
        for h in ("state", "wires"):
            self.assertNotIn("registry+", (PKT / h / "Cargo.lock").read_text())

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], capture_output=True, text=True, check=True).stdout
        doc = json.loads((PKT / "census.json").read_text())
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", out)

    def test_shard_holds_exactly_the_census(self):
        doc = json.loads((PKT / "census.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows/fam-a-order-decoders.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])

    def test_tls_rewrite_is_checked_exactly(self):
        """Windows with a GOTTPOFF field pass only with the exact linker rewrite of its three opcode bytes."""
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        doc = json.loads((PKT / "census.json").read_text())
        pool = (PKT / "bodies.bin").read_bytes()
        tls = [w for w in doc["windows"] if any(r["type"] == 22 for r in w["relocations"])]
        self.assertTrue(tls)
        target = ROOT / "artifacts/node/115/hl-node"
        if not target.exists():
            self.skipTest("target binary not present")
        sys.path.insert(0, str(ROOT / "research/work-items/RE-008-alt-state-decoders"))
        import census
        t = census.Target()
        for w in tls:
            body, tb = pool[w["offset"]:w["offset"] + w["end"] - w["start"]], t.read(w["start"], w["end"] - w["start"])
            self.assertTrue(byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"])
            plain = [{k: v for k, v in r.items() if k != "relaxation"} for r in w["relocations"]]
            with self.assertRaises(ValueError):
                byte_progress.compare(body, tb, plain)
            for r in w["relocations"]:
                if r["type"] == 22:
                    self.assertEqual(body[r["offset"] - 2], 0x8b)       # compiled: mov reg, [rip+x@GOTTPOFF]
                    self.assertEqual(tb[r["offset"] - 2], 0xc7)         # linked: mov reg, imm32

    def test_locus_and_exchange_element_table(self):
        rows = [l.split("\t") for l in (PKT / "state-fields/fields.tsv").read_text().splitlines()[1:]]
        self.assertEqual([r[0] for r in rows].count("Locus"), 16)
        self.assertEqual([r[0] for r in rows].count("Exchange"), 59)
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone not installed")
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("target binary not present")
        out = subprocess.run([sys.executable, str(PKT / "state-fields/fields.py")], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, (PKT / "state-fields/fields.tsv").read_text())


if __name__ == "__main__":
    unittest.main()
