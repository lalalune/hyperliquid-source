import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-011-i3922-evm-rpc-server-macro'


class ServerMacro115Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'Cargo.lock', 'Cargo.toml', 'README.md', 'addresses.txt', 'build.sh', 'extract.py', 'link.py', 'objects.bin', 'objects.json', 'offline.log', 'records.json', 'src/lib.rs', 'src/main.rs', 'target.py', 'verify.py'})
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PKT / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertTrue((PKT / 'offline.log').read_text().startswith(run.stdout))
        self.assertNotIn("'wrong'", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / 'records.json').read_text())['records']
        shard = json.loads((ROOT / 'research/byte-windows/evm-rpc-server-macro.json').read_text())
        # Other packets may add windows to this shard; they carry their own records.
        prefix = PKT.relative_to(ROOT).as_posix() + '/'
        def _own_entry(w):
            cur = w
            while isinstance(cur, dict):
                rel = cur.get('relocations')
                if isinstance(rel, dict) and rel.get('path', '').startswith(prefix):
                    return cur
                cur = cur.get('prior_candidate')
            return None
        own = [(w, e) for w in shard['windows'] if (e := _own_entry(w)) is not None]
        self.assertEqual(len(own), 59)
        for w, e in own:
            r = records[e['relocations']['pointer'][1]]
            self.assertEqual((w['start'], w['end'], w['target_body_sha256']),
                             (r['start'], r['end'], r['target_body_sha256']))
            self.assertEqual(w['component'] == 'evm-rpc', 'dependency' not in w)


if __name__ == '__main__':
    unittest.main()
