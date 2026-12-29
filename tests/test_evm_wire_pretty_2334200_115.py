"""RE-011 #3918: exact match & unwind closure for TransactionWire (0x2334200) and SignedAuthorizationWire (0x2336d60) pretty JSON writers."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3918-evm-wire-pretty-2334200"
SHARD = ROOT / "research/byte-windows/evm-wire-pretty-2334200-115.json"
INDEX = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as ev_text  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


class EvmWirePretty2334200Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        cls.shard = json.loads(SHARD.read_text(encoding="utf-8"))

    def test_manifest_covers_all_packet_files(self):
        lines = (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        listed = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            p = PKT / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, rel)
            listed.add(rel)
        actual = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, actual)

    def test_verify_check_and_self_test(self):
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--check", "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK OK: 0x2334200", r.stdout)
        self.assertIn("CHECK OK: 0x2336d60", r.stdout)
        self.assertIn("SELF-TEST OK", r.stdout)

    def test_exact_match_unwinds_and_index_pins(self):
        self.assertTrue(self.rec["dual_clean_offline_rebuild_identical"])
        r_tx, r_auth = self.rec["records"]
        self.assertEqual((r_tx["address"], r_tx["end"], r_tx["length"], r_tx["non_relocation_differences"]), ("0x2334200", "0x2335b88", 6536, 0))
        self.assertEqual((r_tx["non_relocation_bytes"], r_tx["relocation_bytes"], r_tx["raw_equal_bytes"]), (5884, 652, 5958))
        self.assertEqual((r_tx["relocation_count"], r_tx["predicted_relocations"], r_tx["target_filled_relocations"]), (163, 5, 158))
        self.assertEqual(r_tx["jump_table"]["arms_relative"], ["0x40", "0x3bc", "0x1fc", "0x2dc", "0x11c"])
        self.assertEqual((r_tx["unwind"]["result"], r_tx["unwind"]["record"], r_tx["unwind"]["fde_bytes"], r_tx["unwind"]["lsda_bytes"]), ("equal", "5f18724b1f4dd73d", 80, 0))

        self.assertEqual((r_auth["address"], r_auth["end"], r_auth["length"], r_auth["non_relocation_differences"]), ("0x2336d60", "0x2337053", 755, 0))
        self.assertEqual((r_auth["non_relocation_bytes"], r_auth["relocation_bytes"], r_auth["raw_equal_bytes"]), (651, 104, 660))
        self.assertEqual((r_auth["relocation_count"], r_auth["predicted_relocations"], r_auth["target_filled_relocations"]), (26, 0, 26))
        self.assertEqual((r_auth["unwind"]["result"], r_auth["unwind"]["record"], r_auth["unwind"]["fde_bytes"], r_auth["unwind"]["lsda_bytes"]), ("equal", "c3eba789d7ba95e3", 60, 0))

        target = uc.load_target()
        self.assertEqual(len(self.shard["windows"]), 2)
        for w, r0 in zip(self.shard["windows"], self.rec["records"]):
            self.assertEqual(w["component"], "evm")
            self.assertEqual(w["source"]["body_sha256"], r0["rebuilt_sha256"])
            self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target))

        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        self.assertIn("research/byte-windows/evm-wire-pretty-2334200-115.json", idx["shards"])
        ev = idx["evidence_sha256"]
        self.assertEqual(ev["research/work-items/RE-011-i3918-evm-wire-pretty-2334200/bodies.bin"], hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest())
        self.assertEqual(ev["research/work-items/RE-011-i3918-evm-wire-pretty-2334200/records.json"], hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest())
        self.assertEqual(ev["research/byte-windows/evm-wire-pretty-2334200-115.json"], hashlib.sha256(SHARD.read_bytes()).hexdigest())

    def test_registered_once_no_overlap(self):
        targets = [(0x2334200, 0x2335B88, "node115-evm-wire-pretty-2334200"), (0x2336D60, 0x2337053, "node115-evm-auth-pretty-2336d60")]
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        for start, end, want_id in targets:
            hits = []
            for w in idx.get("windows", []):
                if w.get("target") == "node115" and w["start"] < end and w["end"] > start:
                    hits.append(("byte-windows.json", w["id"]))
            for sp in sorted((ROOT / "research/byte-windows").glob("*.json")):
                for w in json.loads(sp.read_text(encoding="utf-8")).get("windows", []):
                    if w.get("target") == "node115" and w["start"] < end and w["end"] > start:
                        hits.append((sp.name, w["id"]))
            self.assertEqual(hits, [("evm-wire-pretty-2334200-115.json", want_id)])

    def test_committed_evidence_text_clean(self):
        touched = [
            "research/byte-windows/evm-wire-pretty-2334200-115.json",
            "research/byte-windows.json",
            "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/MANIFEST.sha256",
            "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/README.md",
            "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/offline.log",
            "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/records.json",
        ]
        for rel in touched:
            name, why = ev_text.examine(rel)
            self.assertIsNone(why, f"{name}: {why}")


if __name__ == "__main__":
    unittest.main()
