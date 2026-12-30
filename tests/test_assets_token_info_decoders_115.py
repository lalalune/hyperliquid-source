"""Check the saved TokenInfo and PerpMeta reader packet of node #115: digests, windows, shard, type and offline replay."""
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-004-node115-token-info-decoders'
SHARD = ROOT / 'research/byte-windows/assets-token-info-decoders.json'


class TokenInfoDecoders115(unittest.TestCase):
    def test_manifest_and_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-token-info-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'functions.tsv', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/action_variants.rs', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/content.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log'])
        rows = [x.split('  ', 1) for x in (PKT / 'MANIFEST.sha256').read_text().splitlines()]
        have = {p.relative_to(PKT).as_posix() for p in PKT.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({p for _, p in rows}, have - {'MANIFEST.sha256'})
        for want, path in rows:
            self.assertEqual(hashlib.sha256((PKT / path).read_bytes()).hexdigest(), want, path)
        self.assertNotIn('registry+', (PKT / 'harness/Cargo.lock').read_text())

    def test_windows_and_shard(self):
        doc = json.loads((PKT / 'census.json').read_text())
        shard = json.loads(SHARD.read_text())['windows']
        self.assertEqual((doc['windows_total'], doc['bytes_total'], doc['raw_equal_bytes']), (5, 29660, 27820))
        self.assertEqual([(w['start'], w['end'], w['component'], w['body_sha256']) for w in doc['windows']],
                         [(w['start'], w['end'], w['component'], w['source']['body_sha256']) for w in shard])
        self.assertTrue(all(w['component'] == 'assets' and ('TokenInfo' in w['symbol'] or 'PerpMeta' in w['symbol']) for w in doc['windows']))
        if (ROOT / 'artifacts/node/115/hl-node').is_file():
            out = subprocess.run([sys.executable, '-B', str(PKT / 'census.py'), '--verify'], capture_output=True,
                                 text=True, check=True).stdout
            self.assertIn('verified 5 windows 29660 bytes 27820 raw-equal', out)

    def test_type_defaults(self):
        src = (PKT / 'harness/l/src/trackers.rs').read_text()
        body = src[src.index('pub struct TokenInfo {'):]
        body = body[:body.index('}')]
        defaulted = re.findall(r'serde\(default\)\]\s*pub (\w+):', body)
        self.assertEqual(defaulted, ['annotation'])

    def test_credited_once(self):
        # Other packets match these same five extents and hold the credit in the
        # shards named here, so this packet's own shard stays out of the registry.
        sys.path.insert(0, str(ROOT / 'tools'))
        import byte_progress
        owners = {0x18039c0: 'node115-bytes-visit-seq-perpmeta-18039c0',
                  0x1805380: 'node115-re004-token-info-rmp-1805380',
                  0x2f89c10: 'node115-re004-token-info-rmp-2f89c10',
                  0x30e94a0: 'node115-bytes-visit-seq-perpmeta-30e94a0',
                  0x4be2cc0: 'node115-re004-perp-meta-rmp-4be2cc0'}
        rows = byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']
        windows = json.loads((PKT / 'census.json').read_text())['windows']
        self.assertEqual({w['start'] for w in windows}, set(owners))
        for w in windows:
            found = [(r['id'], r['start'], r['end'], r['component'], r['target_body_sha256']) for r in rows
                     if r.get('target') == 'node115' and r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, [(owners[w['start']], w['start'], w['end'], 'assets', w['target_body_sha256'])])


if __name__ == '__main__':
    unittest.main()
