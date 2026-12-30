"""RE-004 (#3908): assets-p02 rebuilds: one match, two same-extent near misses, eight extent mismatches."""
import hashlib
import importlib.util
import io
import json
import contextlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-p02v-assets-near-miss-extents'
REL = PACKET.relative_to(ROOT).as_posix()
# Matched since; the windows now have the evidence of RE-005-i3912-register-asset2-content,
# RE-004-node115-asset-name-index, RE-004-node115-fill-status (0x5a22...) and RE-004-node115-quote-fee-payer (0x54e...).
MATCHED_ELSEWHERE = {0x46afc60, 0x46aa760, 0x5a22c10, 0x5a22910, 0x54e46c0, 0x54e50b0}
# Replaced by full matches in research/byte-windows/re-004-node115-spot-deployer-check.json (the first two)
# and re-004-node115-spot-closeout.json.
REPLACED = {0x55cee20, 0x55cf140, 0x54ef2c0, 0x54ef7b0}


def load():
    spec = importlib.util.spec_from_file_location('census_p02v', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02vExtentMismatch(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-p02v-assets-near-miss-extents/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'aname/Cargo.lock', 'aname/Cargo.toml', 'aname/bin/Cargo.toml', 'aname/bin/src/main.rs', 'aname/l1/Cargo.toml', 'aname/l1/src/lib.rs', 'bodies.bin', 'census.py', 'close/Cargo.lock', 'close/Cargo.toml', 'close/bin/Cargo.toml', 'close/bin/src/main.rs', 'close/l1/Cargo.toml', 'close/l1/src/ledger.rs', 'close/l1/src/lib.rs', 'close/l1/src/names.rs', 'close/l1/src/qtys/impl_ntl.rs', 'close/l1/src/qtys/mod.rs', 'close/l1/src/removal.rs', 'close/l1/src/spot_meta.rs', 'close/l1/src/totals.rs', 'close/l1/src/volume.rs', 'fee/Cargo.lock', 'fee/Cargo.toml', 'fee/bin/Cargo.toml', 'fee/bin/src/main.rs', 'fee/l1/Cargo.toml', 'fee/l1/src/error.rs', 'fee/l1/src/fee.rs', 'fee/l1/src/l1_map.rs', 'fee/l1/src/ledger.rs', 'fee/l1/src/lib.rs', 'fee/l1/src/spot_meta.rs', 'offline.log', 'owner/Cargo.lock', 'owner/Cargo.toml', 'owner/bin/Cargo.toml', 'owner/bin/src/main.rs', 'owner/l1/Cargo.toml', 'owner/l1/src/deploy.rs', 'owner/l1/src/lib.rs', 'owner/l1/src/spot_meta.rs', 'owner/one/Cargo.toml', 'owner/one/src/lib.rs', 'ptoken/Cargo.lock', 'ptoken/Cargo.toml', 'ptoken/bin/Cargo.toml', 'ptoken/bin/src/main.rs', 'ptoken/l1/Cargo.toml', 'ptoken/l1/src/lib.rs', 'rareq/Cargo.lock', 'rareq/Cargo.toml', 'rareq/bin/Cargo.toml', 'rareq/bin/src/main.rs', 'rareq/l1/Cargo.toml', 'rareq/l1/src/deploy.rs', 'rareq/l1/src/lib.rs', 'records.json', 'specs.json', 'spot/Cargo.lock', 'spot/Cargo.toml', 'spot/bin/Cargo.toml', 'spot/bin/src/main.rs', 'spot/l1/Cargo.toml', 'spot/l1/src/lib.rs', 'spot/l1/src/perp_meta.rs', 'spot/l1/src/qa.rs', 'spot/l1/src/qtys/mod.rs', 'spot/l1/src/spot_meta.rs', 'spot/qtys/Cargo.toml', 'spot/qtys/src/lib.rs', 'summarize/Cargo.lock', 'summarize/Cargo.toml', 'summarize/bin/Cargo.toml', 'summarize/bin/src/main.rs', 'summarize/l1/Cargo.toml', 'summarize/l1/src/lib.rs', 'summarize/l1/src/perp_meta.rs', 'summarize/l1/src/qa.rs', 'summarize/l1/src/qtys/mod.rs', 'summarize/qtys/Cargo.toml', 'summarize/qtys/src/lib.rs'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(load().verify(), 0)
        self.assertIn('functions 11, 8 extent-mismatch, 2 same-extent unmatched, 1 matched, checks passed: True', buf.getvalue())

    def test_registry_matches_records(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        shard = json.loads((ROOT / 'research/byte-windows/assets-p02.json').read_text())['windows']
        mine = dict((w['start'], w) for w in shard if w['id'].startswith('node115-fp-i3908-p02v-'))
        self.assertEqual(len(mine), 11 - len(REPLACED))
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        for n in ('records.json', 'bodies.bin'):
            self.assertEqual(pins[REL + '/' + n], hashlib.sha256((PACKET / n).read_bytes()).hexdigest())
        for r in records:
            same = 'relocations' in r
            start, end = (r['start'], r['end']) if same else (int(r['start'], 16), int(r['end'], 16))
            if start in REPLACED:
                self.assertNotIn(start, mine)
                continue
            w = mine[start]
            prior = w
            while prior.get('prior_candidate') and REL not in prior.get('evidence', ''):
                prior = prior['prior_candidate']
            if start in MATCHED_ELSEWHERE:
                self.assertNotIn('comparison_mode', w)
                self.assertNotIn(REL, prior['evidence'])
                continue
            self.assertEqual(w['end'], end)
            self.assertEqual((prior['source']['offset'], prior['source']['length'], prior['source']['body_sha256']),
                             (r['source_offset'], r['source_length'], r['source_body_sha256']))
            self.assertEqual(w['end'] - w['start'] == r['source_length'], same)
            if same:
                self.assertNotIn('comparison_mode', w)
                self.assertEqual(prior['relocations']['path'], REL + '/records.json')
                self.assertEqual('unmatched same-extent candidate' in w['label'], start != 0x46dfe20)
            else:
                self.assertEqual(w['comparison_mode'], 'extent-mismatch')
                self.assertIn('unmatched extent-mismatch candidate', w['label'])

    def test_match_status_and_corruption(self):
        census = load()
        data, text, _ = census.load_target()
        bodies = (PACKET / 'bodies.bin').read_bytes()
        records = json.loads((PACKET / 'records.json').read_text())['records']
        unequal = {}
        for r in records:
            if 'relocations' not in r:
                continue
            at = text['offset'] + r['start'] - text['address']
            target = data[at:at + r['end'] - r['start']]
            source = bodies[r['source_offset']:r['source_offset'] + r['source_length']]
            m = census.compare(source, target, r['relocations'])
            unequal[r['start']] = len(m['non_relocation_difference_offsets'])
            self.assertEqual(m['relocation_qualified'], r['start'] == 0x46dfe20)
            bad = bytearray(source)
            bad[0] ^= 1
            self.assertIn(0, census.compare(bytes(bad), target, r['relocations'])['non_relocation_difference_offsets'])
        self.assertEqual(unequal, {0x46dfe20: 0, 0x54ef2c0: 12, 0x54ef7b0: 12})


if __name__ == '__main__':
    unittest.main()
