import csv
import hashlib
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-owner-ledger"


class VaultsOwnerLedgerTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-owner-ledger/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callers.py', 'enum_arms.py', 'ledger.tsv', 'offline.log', 'spot_read.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_cited_facts(self):
        check = runpy.run_path(str(PACKET / "verify.py"))
        check["main"]()
        rows = {r["start"]: r for r in csv.DictReader((PACKET / "ledger.tsv").open(), delimiter="\t")}
        row = rows["0x2c3f5e0"]
        self.assertEqual(row["owner"], "exchange")
        self.assertFalse(check["check"](dict(row, evidence="loc:l1/src/vault/mod.rs:314")))
        self.assertFalse(check["check"](dict(rows["0x366b0d0"], evidence="calls:0x366aca0")))
        vault = rows["0x1aec430"]
        self.assertEqual((vault["class"], vault["owner"]), ("decoder", "vaults"))
        self.assertTrue(check["check"](vault))
        self.assertFalse(check["check"](dict(vault, evidence="derive:struct Vault with 12 elements")))
        self.assertFalse(check["check"](dict(vault, evidence="derive:struct SubAccount with 3 elements")))


if __name__ == "__main__":
    unittest.main()
