"""Node #115 spot status code 9 writer (RE-010-node115-spot-code9-writer)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-spot-code9-writer"


class Code9Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-spot-code9-writer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/exchange/tests/data/spot_code9_115.tsv', '../../../src/exchange/tests/spot_call_115.rs', '../../../tests/test_spot_code9_writer_115.py', 'README.md', 'code9.log', 'code9.py', 'rust.log'])
        out = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PKT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_exempt_pair_rerun_and_patch(self):
        sys.path.insert(0, str(PKT))
        import code9

        image = code9.x.load_image()
        self.assertEqual(hashlib.sha256(image.blob).hexdigest(), code9.DIGEST)
        case = next(c for c in code9.cases() if c[0] == "exempt_pair")
        lines, log = code9.run(image, case)
        self.assertIn("\n".join(lines) + "\n", code9.VECTORS.read_text())
        self.assertEqual(log["code", 9, "0x58e27a8"], 1)
        self.assertEqual(log["decision", 2], 1)
        self.assertEqual(log["remove", "0x5907e09", 9], 1)
        # The immediate at 0x5907799 is the code: patched, only that line changes.
        patched, _ = code9.run(image, case, {code9.CODE9: 42})
        diff = [(a, b) for a, b in zip(lines, patched) if a != b]
        self.assertEqual(len(patched), len(lines))
        self.assertEqual(len(diff), 1)
        self.assertTrue(diff[0][0].startswith("event 3 9 ") and diff[0][1].startswith("event 3 42 "))
        log_text = (PKT / "code9.log").read_text()
        self.assertIn("sha256 " + hashlib.sha256(code9.VECTORS.read_bytes()).hexdigest(), log_text)


if __name__ == "__main__":
    unittest.main()
