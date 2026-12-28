"""RE-015 (#3909): node #115 STATIC_CONFIG consumer 0x5620340 (freeze_abci_height path) rebuild checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-015-node115-freeze-abci-height-path'
_SPEC = importlib.util.spec_from_file_location('re015_freeze_abci_height_rebuild', PACKET / 'rebuild.py')
rebuild = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rebuild)


def have_rustc_195() -> bool:
    if shutil.which('rustc') is None:
        return False
    try:
        out = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0 and out.stdout.startswith('rustc 1.95.0')


class FreezeAbciHeightPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.obj = (PACKET / 'object.bin').read_bytes()
        data = (ROOT / rebuild.TARGET_REL).read_bytes()
        cls.node = rebuild.Node(data)
        cls.sha = hashlib.sha256(data).hexdigest()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-freeze-abci-height-path/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'lib.rs', 'object.bin', 'offline.log', 'rebuild.py', 'records.json'])
        lines = [x for x in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_object_relocation_qualified(self) -> None:
        self.assertEqual(self.sha, rebuild.TARGET_SHA256)
        self.assertEqual(self.node.fdes[rebuild.FN_VA], rebuild.FN_END)
        self.assertFalse((PACKET / 'linked.bin').exists())
        target = self.node.read(rebuild.FN_VA, rebuild.FN_END - rebuild.FN_VA)
        cmp = rebuild.byte_progress.compare(self.obj, target, self.rec['object_relocations'])
        self.assertTrue(cmp['relocation_qualified'])
        self.assertEqual(cmp['raw_equal_bytes'], 100)
        w = self.rec['window']
        self.assertEqual((w['bytes'], w['raw_equal_bytes'], w['raw_equal'], w['relocation_qualified']), (123, 100, False, True))
        self.assertEqual(w['source_sha256'], hashlib.sha256(self.obj).hexdigest())
        self.assertTrue(w['placed_destinations_equal_node'])
        self.assertEqual(len(self.rec['relocations']), 7)
        self.assertEqual(len(self.rec['object_relocations']), 7)

    def test_controls_recorded(self) -> None:
        c = self.rec['controls']
        self.assertFalse(c['field_home_dir']['equal_to_target'])
        self.assertFalse(c['field_code_dir']['equal_to_target'])
        self.assertEqual(c['plus8_displacement_shift_fails'], '7/7')
        self.assertTrue(c['bit0_flip_fails'])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_text(encoding='utf-8'))
        hits = [w for w in shard['windows'] if w['id'] == 'node115-abci-freeze-abci-height-path-5620340']
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]['start'], hits[0]['end']), (rebuild.FN_VA, rebuild.FN_END))
        self.assertEqual(hits[0]['target_body_sha256'], self.rec['window']['target_body_sha256'])
        self.assertEqual(hits[0]['component'], 'abci')
        # Wave 2 placed only the resolved fields and retained the original compiler evidence.
        wave = 'research/work-items/RE-009-i3923-abci-relocations-wave2-115'
        active = hits[0]
        while active.get('evidence') != wave + '/comparison.json' and 'prior_candidate' in active:
            active = active['prior_candidate']
        self.assertEqual(active['target'], 'node115')
        prior = active['prior_candidate']
        for key in ('id', 'start', 'end', 'target_body_sha256', 'component', 'target'):
            self.assertEqual(prior[key], active[key])
        self.assertEqual(prior['source'], dict(path=str(PACKET.relative_to(ROOT) / 'object.bin'),
                                               encoding='binary', offset=0, length=len(self.obj),
                                               body_sha256=hashlib.sha256(self.obj).hexdigest()))
        self.assertEqual(prior['relocations'], {'path': 'research/work-items/RE-015-node115-freeze-abci-height-path/records.json', 'pointer': ['object_relocations']})

        wave = 'research/work-items/RE-009-i3923-abci-relocations-wave2-115'
        self.assertEqual(active['evidence'], wave + '/comparison.json')
        self.assertEqual(active['relocations'], {'path': active['evidence'], 'pointer': ['records', 537, 'relocations']})
        row = json.loads((ROOT / active['evidence']).read_bytes())['records'][537]
        self.assertEqual((row['id'], row['start'], row['end']), (active['id'], active['start'], active['end']))
        digest = '43dd23b5434a329769cc1d37e22894b239a07a00cc427cd31aec2aa839c3947b'
        self.assertEqual(active['source'], dict(path=wave + '/placed.bin', encoding='binary',
                                                offset=400255, length=len(self.obj), body_sha256=digest))
        self.assertEqual((row['source_offset'], row['source_body_sha256']), (400255, digest))
        placed = (ROOT / active['source']['path']).read_bytes()[400255:400255 + len(self.obj)]
        self.assertEqual(hashlib.sha256(placed).hexdigest(), digest)
        remaining = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend')}
                     for r in self.rec['object_relocations'] if r['offset'] not in (36, 60, 117)]
        self.assertEqual(row['relocations'], remaining)

    @unittest.skipUnless(have_rustc_195(), 'rustc +1.95.0 not installed')
    def test_live_rebuild_matches_committed(self) -> None:
        rec, code = rebuild.compute()
        self.assertEqual(code, self.obj)
        self.assertEqual(rec, self.rec)


if __name__ == '__main__':
    unittest.main()
