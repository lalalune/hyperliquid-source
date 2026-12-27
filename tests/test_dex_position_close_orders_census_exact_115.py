"""Regression: dex-position-close-orders verify must refuse a census that is not the exact expected record set."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-007-node115-dex-position-close-orders"
NODE = ROOT / "artifacts/node/115/hl-node"


class CensusExact(unittest.TestCase):
    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_tampered_census_is_refused(self):
        with tempfile.TemporaryDirectory(dir=PACKET.parent) as d:
            for name in ("verify.py", "census.json", "bodies.bin"):
                (Path(d) / name).write_bytes((PACKET / name).read_bytes())
            doc = json.loads((PACKET / 'census.json').read_text())
            doc['records'] = []
            (Path(d) / 'census.json').write_text(json.dumps(doc))
            p = subprocess.run([sys.executable, "-B", str(Path(d) / "verify.py") , "--check"],
                               cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
