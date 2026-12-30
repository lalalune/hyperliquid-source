"""#3912 HIP-3 MessagePack buffered SetSubDeployerInput writer (0x45a09f0). All input is offline."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows

PACKET = ROOT / 'research/work-items/RE-010-i3912-hip3-sub-deployer-rmp-45a09f0'
SHARD = ROOT / 'research/byte-windows/re-010-i3912-hip3-sub-deployer-content-115.json'


class Hip3SubDeployerRmp45a09f0(unittest.TestCase):
    def test_node_operands_unwind_and_controls(self):
        run = subprocess.run(
            [sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'],
            text=True,
            capture_output=True,
            cwd=ROOT,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('call 0x467bc2e to 0x45a09f0', run.stdout)
        self.assertIn("'bytes': 2003, 'raw_equal': 1815", run.stdout)
        self.assertIn('49 fields, 1807 fixed bytes, CIE/FDE/LSDA equal', run.stdout)
        self.assertIn('3 invalid object references rejected', run.stdout)
        self.assertIn('1807 non-reloc byte flips and 13 structural/frame corruptions rejected', run.stdout)

    def test_manifest_complete_and_valid(self):
        manifest = PACKET / 'MANIFEST.sha256'
        entries = {}
        for line in manifest.read_text().splitlines():
            digest_hex, rel = line.split('  ', 1)
            entries[rel] = digest_hex
        committed = sorted(p.name for p in PACKET.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(entries), committed)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-hip3-sub-deployer-rmp-45a09f0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'build.sh', 'driver.rs', 'offline.log', 'rebuild-linux.log', 'record.json', 'verify.py'])
        for rel, expected in entries.items():
            actual = sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, rel)

    def test_registry_row_replacement_and_pins(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
        self.assertEqual(registry['shards'].count(SHARD.relative_to(ROOT).as_posix()), 1)
        for path_obj in (SHARD, PACKET / 'body.bin', PACKET / 'record.json'):
            rel = path_obj.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][rel], sha256(path_obj.read_bytes()).hexdigest())
        rows = json.loads(SHARD.read_bytes())['windows']
        live = next(r for r in rows if r['id'] == 'node115-i3912-hip3-sub-deployer-content-45a09f0')
        self.assertEqual((live['start'], live['end']), (0x45a09f0, 0x45a11c3))
        self.assertEqual(live['component'], 'action-wire')
        self.assertEqual(live['dependency'], 'vendored-crates')
        self.assertEqual(live['source']['length'], 2003)
        self.assertEqual((ROOT / live['source']['path']).stat().st_size, 2003)
        self.assertNotIn('comparison_mode', live)
        self.assertEqual(live['relocations']['pointer'], ['records', 0, 'relocations'])
        prior = live['prior_candidate']
        self.assertEqual(prior['comparison_mode'], 'extent-mismatch')
        self.assertEqual(prior['source']['length'], 1955)
        checker = ReplacedRows(ROOT, registry)
        result = checker.compare(live)
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual(result['equal_non_relocation_bytes'], 1807)
        self.assertEqual(result['raw_equal_bytes'], 1815)


if __name__ == '__main__':
    unittest.main()
