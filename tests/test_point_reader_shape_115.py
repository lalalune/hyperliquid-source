import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / 'research' / 'work-items' / 'RE-009-node115-point-reader-shape'
BIN = REPO / 'artifacts' / 'node' / '115' / 'hl-node'


class TestPointReaderShape115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-point-reader-shape/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callers.py', 'compare.py', 'keys-impl-module.patch', 'keys-type.patch', 'match.json', 'match.py', 'offline.log', 'point-match.patch', 'point-rebuilt.bin', 'point-shape.patch', 'probe.sh', 'verify.py'])
        res = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET_DIR,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    def test_log_records_both_builds(self) -> None:
        log = (PACKET_DIR / 'offline.log').read_text()
        self.assertIn('baseline: model 257 B, target 394 B', log)
        self.assertIn('patched: model 361 B, target 394 B', log)
        self.assertIn('STATIC PASS', log)

    def test_log_records_key_owner_variants(self) -> None:
        log = (PACKET_DIR / 'offline.log').read_text()
        self.assertIn('keys-type: model 347 B, target 394 B', log)
        self.assertIn('keys-type first call: R_X86_64_PLT32', log)
        self.assertIn('keys-impl-module first call: R_X86_64_PLT32', log)
        self.assertIn('rel32 transfers: 8; .rela.dyn address references: 0', log)

    @unittest.skipUnless(BIN.exists(), 'captured binary not present')
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, '-B', str(PACKET_DIR / 'verify.py')], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn('STATIC PASS', res.stdout)

    @unittest.skipUnless(BIN.exists(), 'captured binary not present')
    def test_callers_scan(self) -> None:
        res = subprocess.run([sys.executable, '-B', str(PACKET_DIR / 'callers.py')], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn('rel32 transfers: 8; .rela.dyn address references: 0', res.stdout)

    def test_log_records_match_build(self) -> None:
        log = (PACKET_DIR / 'offline.log').read_text()
        self.assertIn('point-match: model 394 B, target 394 B; normalized insns model 93 target 93; matching 93; diff lines 0', log)
        self.assertIn('equals point-rebuilt.bin and relocations: True', log)
        self.assertIn('placed equal True', log)

    def test_registered_window(self) -> None:
        import json
        rec = json.loads((PACKET_DIR / 'match.json').read_text())
        self.assertTrue(rec['placed_equal'] and rec['unmasked_equal'])
        self.assertEqual(rec['fde_extent'], [0x2698F40, 0x26990CA])
        shard = json.loads((REPO / 'research' / 'byte-windows' / 'fp-storage.json').read_text())
        wins = [w for w in shard['windows'] if w['id'] == 'node115-fp-storage-block-point-2698f40']
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]['start'], wins[0]['end']), (0x2698F40, 0x26990CA))
        self.assertEqual(wins[0]['target_body_sha256'], rec['target_body_sha256'])

    @unittest.skipUnless(BIN.exists(), 'captured binary not present')
    def test_match_verify(self) -> None:
        res = subprocess.run([sys.executable, '-B', str(PACKET_DIR / 'match.py'), '--verify'], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn('placed equal True', res.stdout)
        self.assertIn('match.json reproduces: True', res.stdout)


if __name__ == '__main__':
    unittest.main()
