"""Checks for RE-012-node115-cli-structopt-derive (node 115, issue 3927)."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-cli-structopt-derive"


class CliStructoptTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-cli-structopt-derive/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiled.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/cli_types.rs', 'probe/node/src/hl_node.rs', 'probe/node/src/lib.rs', 'records.json', 'safe-main.rs', 'verify.py'])
        listed = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            listed[name] = digest
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(files - {"MANIFEST.sha256"}, set(listed))

    def test_records_match_the_target_and_log(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("24 functions, 61258 bytes, 57410 raw equal, all equal outside operands", out)
        self.assertIn("rejected bit flips: 56602", out)
        self.assertTrue((PACKET / "offline.log").read_text().endswith(out))


if __name__ == "__main__":
    unittest.main()
