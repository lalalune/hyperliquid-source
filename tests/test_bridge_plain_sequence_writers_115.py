"""RE-011 #3917: two event-id writers of the bridge from the published rmp-serde."""
import contextlib
import hashlib
import io
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-plain-sequence-writers"


class BridgePlainSequenceWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = runpy.run_path(str(PACKET / "verify.py"))
        cls.compiled, cls.given = json.loads((PACKET / "compiled.json").read_text()), cls.tool["load"]()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-plain-sequence-writers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiled.json', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        self.assertEqual(len(self.tool["check"](self.compiled, self.given)), 2)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.tool["self_test"](self.compiled, self.given)
        self.assertIn("corrupted inputs refused", out.getvalue())

    def test_rows_use_these_bodies_and_keep_the_older_row(self):
        rows = {w["start"]: w for w in json.loads((ROOT / self.tool["SHARD"]).read_text())["windows"]}
        for start in self.tool["STARTS"]:
            row = rows[start]
            chain = []
            while row:
                chain.append(row["source"]["path"].split("/")[2])
                self.assertEqual(row["target_body_sha256"], rows[start]["target_body_sha256"])
                row = row.get("prior_candidate")
            self.assertIn(PACKET.name, chain)
            self.assertIn("RE-002-node115-state-sequence-writers", chain)


if __name__ == "__main__":
    unittest.main()
