import subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/byte_window_overlaps.py"
REG = "research/byte-windows.json"


class ByteWindowOverlapsNonfinite(unittest.TestCase):
    def run_tool(self, registry):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / REG
            target.parent.mkdir(parents=True)
            target.write_text(registry)
            return subprocess.run([sys.executable, str(TOOL)], cwd=tmp,
                                  capture_output=True, text=True)

    def test_nonfinite_registry_is_malformed_not_clean(self):
        # byte_progress.loads_evidence refuses NaN/Infinity and
        # overflowing literals such as 1e999 whole; plain json.loads
        # decoded them into fields this sweep does not read, so a
        # registry the reader rejects reported clean (exit 0, no
        # output) here.
        for token in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(token=token):
                result = self.run_tool(
                    '{"schema_version":1,"windows":[{"id":"a",'
                    '"target":"node115","start":0,"end":16,'
                    f'"score":{token}}}]}}')
                self.assertEqual(result.returncode, 2,
                                 result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("byte_window_overlaps:", result.stderr)

    def test_finite_registry_still_clean(self):
        result = self.run_tool(
            '{"schema_version":1,"windows":[{"id":"a",'
            '"target":"node115","start":0,"end":16,"score":1.5}]}')
        self.assertEqual((result.returncode, result.stdout), (0, ""),
                         result.stderr)


if __name__ == "__main__":
    unittest.main()
