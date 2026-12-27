"""Regression: exchange-reduce-queue-filter-2346ea0 verify must refuse a census that is not the exact expected record set."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-node115-exchange-reduce-queue-filter-2346ea0"
NODE = ROOT / "artifacts/node/115/hl-node"


class CensusExact(unittest.TestCase):
    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_tampered_census_is_refused(self):
        with tempfile.TemporaryDirectory(dir=PACKET.parent) as d:
            for name in ("verify.py", "census.json", "bodies.bin", "specs.json"):
                (Path(d) / name).write_bytes((PACKET / name).read_bytes())
            doc = json.loads((PACKET / 'census.json').read_text())
            doc['node_sha256'] = '0' * 64
            doc['records'][0]['role'] = 'not the spec role'
            (Path(d) / 'census.json').write_text(json.dumps(doc))
            p = subprocess.run([sys.executable, "-B", str(Path(d) / "verify.py")],
                               cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
