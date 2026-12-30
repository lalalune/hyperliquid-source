"""RE-004 #3908: the spotDeploy arms that store a record of a token or deployer, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-token-records"


class SpotTokenRecords115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_token_records_115", PKT / "emulate.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        head, *rows = (line.split("\t") for line in (PKT / "cases.tsv").read_text().splitlines())
        cls.rows = [dict(zip(head, row)) for row in rows]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-token-records/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_only_an_accepted_action_changes_the_store(self):
        self.assertTrue(any(r["outcome"] == "done" and r["before"] != "-" for r in self.rows))
        for r in self.rows:
            if r["outcome"] != "done":
                self.assertEqual(r["before"], r["after"], r["case"])


if __name__ == "__main__":
    unittest.main()
