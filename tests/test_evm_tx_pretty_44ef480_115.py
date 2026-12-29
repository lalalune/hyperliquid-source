"""RE-011 #3918: exact match & unwind closure for TransactionWire pretty JSON serializer (0x44ef480)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3918-evm-tx-pretty-44ef480"
SHARD = ROOT / "research/byte-windows/evm-tx-pretty-44ef480-115.json"
INDEX = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as ev_text  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


class EvmTxPretty44ef480Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        cls.shard = json.loads(SHARD.read_text(encoding="utf-8"))

    def test_manifest_covers_all_packet_files_without_duplicates(self):
        lines = (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        listed = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertNotIn(rel, listed, f"duplicate manifest entry: {rel}")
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
        self.assertIn("CHECK OK: 0x44ef480..0x44f0fd2", r.stdout)
        self.assertIn("SELF-TEST OK: all 12 negative corruption and source controls rejected", r.stdout)

    def test_exact_match_unwind_and_index_pins(self):
        self.assertTrue(self.rec["dual_clean_offline_rebuild_identical"])
        r0 = self.rec["records"][0]
        self.assertEqual(
            (r0["address"], r0["end"], r0["length"], r0["non_relocation_differences"]),
            ("0x44ef480", "0x44f0fd2", 6994, 0),
        )
        self.assertEqual(
            (r0["non_relocation_bytes"], r0["relocation_bytes"], r0["raw_equal_bytes"]),
            (6266, 728, 6344),
        )
        self.assertEqual(
            (r0["relocation_count"], r0["predicted_relocations"], r0["target_filled_relocations"]),
            (182, 5, 177),
        )
        self.assertEqual(r0["jump_table"]["arms_relative"], ['0x3a', '0x242', '0x13e', '0x1c0', '0xbc'])
        self.assertEqual(
            (r0["unwind"]["result"], r0["unwind"]["record"], r0["unwind"]["fde_bytes"], r0["unwind"]["lsda_bytes"]),
            ("equal", "de0efbb4c9e216bf", 80, 0),
        )

        target = uc.load_target()
        self.assertEqual(len(self.shard["windows"]), 1)
        w = self.shard["windows"][0]
        self.assertEqual(w["component"], "evm")
        self.assertEqual(w["source"]["body_sha256"], r0["rebuilt_sha256"])
        self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target))

        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        self.assertIn("research/byte-windows/evm-tx-pretty-44ef480-115.json", idx["shards"])
        ev = idx["evidence_sha256"]
        self.assertEqual(
            ev["research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/bodies.bin"],
            hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev["research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev["research/byte-windows/evm-tx-pretty-44ef480-115.json"],
            hashlib.sha256(SHARD.read_bytes()).hexdigest(),
        )

    def test_registered_once_no_overlap(self):
        start, end, want_id = 0x44EF480, 0x44F0FD2, "node115-evm-tx-pretty-44ef480"
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        hits = []
        for w in idx.get("windows", []):
            if w.get("target") == "node115" and w["start"] < end and w["end"] > start:
                hits.append(("byte-windows.json", w["id"]))
        for sp in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(sp.read_text(encoding="utf-8")).get("windows", []):
                if w.get("target") == "node115" and w["start"] < end and w["end"] > start:
                    hits.append((sp.name, w["id"]))
        self.assertEqual(hits, [("evm-tx-pretty-44ef480-115.json", want_id)])

    def test_committed_evidence_text_clean(self):
        touched = [
            "research/byte-windows/evm-tx-pretty-44ef480-115.json",
            "research/byte-windows.json",
            "research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/MANIFEST.sha256",
            "research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/README.md",
            "research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/offline.log",
            "research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/records.json",
        ]
        for rel in touched:
            name, why = ev_text.examine(rel)
            self.assertIsNone(why, f"{name}: {why}")


if __name__ == "__main__":
    unittest.main()
