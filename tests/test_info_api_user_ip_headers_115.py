import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-info-api-user-ip-headers"


class InfoApiUserIpHeaders115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-user-ip-headers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'census.py', 'observations.json', 'offline.log'])
        rows = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(rows), 4)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_reproduces_observations(self) -> None:
        out = subprocess.run([sys.executable, "-B", str(PKT / "census.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        got = json.loads(out)
        obs = json.loads((PKT / "observations.json").read_text())
        for key in ("target", "controls", "user_ip_rs_locations", "forwarded_in_http_standard_header_block"):
            self.assertEqual(got[key], obs[key], key)
        for row in got["headers"]:
            if row["name"] != "forwarded":
                self.assertEqual(row["case_insensitive_hits"], 0, row["name"])
        self.assertEqual(got["user_ip_rs_locations"][0]["code_refs"], ["0x2e3fe6c", "0x2e40f46"])
        self.assertEqual(got["user_ip_rs_locations"][0]["line"], 28)


if __name__ == "__main__":
    unittest.main()
