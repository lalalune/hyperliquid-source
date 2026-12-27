import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-route-release-shape'


class RouteReleaseShape(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-route-release-shape/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compare.py', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'match.json', 'match.py', 'offline.log', 'route-rebuilt.bin', 'treemap.py'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_static_facts(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'compare.py'), '--static'],
                             cwd=ROOT, capture_output=True, text=True, check=True).stdout
        self.assertIn('distinct normalized shapes among the three releases: 1', out)
        self.assertIn('router 0x57c5abd bytes 49bc0000000000000080 ok', out)
        self.assertIn('router 0x57c5b9b bytes 4c896348 ok', out)
        for a in ('0x5b0a510 153', '0x5b0d4b0 153', '0x5b27940 153'):
            self.assertIn(a, out)

    def test_logged_build(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('rustc 1.95.0 (59807616e 2026-04-14)', log)
        self.assertIn('Route$LT$5_usize$GT$$GT$', log)
        self.assertIn(': 157 bytes, 8 relocations', log)
        self.assertIn('normalized instructions: target 46, model 47', log)
        diff = log.split('differing lines:')[1]
        self.assertIn('-js <local>', diff)
        self.assertIn('+movabs r15, 0x8000000000000000', diff)
        self.assertIn('-call qword ptr [rip + <got>]', diff)

    def test_harness_safe(self):
        for name in ('main.rs', 'lib.rs'):
            src = (PACKET / 'harness/src' / name).read_text()
            self.assertTrue(src.startswith(chr(35) + '![forbid(unsafe_code)]'), name)
            self.assertNotIn('unsafe ', src)


if __name__ == '__main__':
    unittest.main()
