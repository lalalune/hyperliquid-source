import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430"
SHARD = ROOT / "research/byte-windows/risk-spot-payouts-3bf4430-115.json"


class RiskSpotPayouts3bf4430Test(unittest.TestCase):
    def test_manifest_complete_and_valid(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        entries = {}
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            entries[rel] = digest
            p = PKT / rel
            self.assertTrue(p.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, f"digest mismatch for {rel}")
        # Every committed non-manifest file in the packet directory must be listed
        actual = sorted(
            str(p.relative_to(PKT).as_posix())
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        self.assertEqual(sorted(entries.keys()), actual)

    def test_verify_check_and_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--check", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("CHECK OK: 0x3bf4430..0x3bf48df (1199 B)", res.stdout)
        self.assertIn("1127/1127 non-reloc equal (0 diffs)", res.stdout)
        self.assertIn("unwind=equal", res.stdout)
        self.assertIn("SELF-TEST OK:", res.stdout)

    def test_register_check(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PKT / "register.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("REGISTER CHECK OK:", res.stdout)
        self.assertIn("0 overlaps", res.stdout)

    def test_committed_evidence_text_clean(self) -> None:
        sys.path.insert(0, str(ROOT / "tests"))
        import test_committed_evidence_text as tcet  # noqa: E402

        targets = [
            SHARD,
            PKT / "README.md",
            PKT / "records.json",
            PKT / "offline.log",
            PKT / "MANIFEST.sha256",
        ]
        faults = []
        for path in targets:
            _, fault = tcet.examine(path)
            if fault is not None:
                faults.append((path.name, fault))
        self.assertEqual(faults, [], f"committed evidence text faults: {faults}")

    def test_unlinked_relocation_slots_zeroed(self) -> None:
        body = (PKT / "bodies.bin").read_bytes()
        rec = json.loads((PKT / "records.json").read_text())["records"][0]
        self.assertEqual(len(body), 1199)
        self.assertEqual(len(rec["relocations"]), 18)
        for r in rec["relocations"]:
            off = r["offset"]
            self.assertEqual(body[off:off + 4], b"\x00\x00\x00\x00", f"slot {off:#x} not zeroed")


if __name__ == "__main__":
    unittest.main()
