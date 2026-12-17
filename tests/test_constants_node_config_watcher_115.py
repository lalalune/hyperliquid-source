"""RE-015 (3909): node 115 node_config.json watcher constructor 0x2c7ee90, partial rebuild evidence checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-015-node115-node-config-watcher'
_SPEC = importlib.util.spec_from_file_location('re015_node_config_watcher_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class NodeConfigWatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 30)
        for line in lines:
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_partial_status_is_explicit(self) -> None:
        f, r = self.rec['function'], self.rec['rebuild']
        self.assertEqual(self.rec['status'], 'partial')
        self.assertEqual((f['start'], f['end'], f['size']), ('0x2c7ee90', '0x2c7f0f5', 613))
        self.assertFalse(f['registered'])
        self.assertFalse(r['equal'])
        self.assertFalse(r['masked_equal'])
        self.assertEqual((r['ours_size'], r['node_insns'], r['matched_insns_stack_offsets_masked']), (598, 143, 135))

    def test_template_and_callees(self) -> None:
        self.assertEqual(self.rec['template_0x4415b4']['text'], '/hyperliquid_data/node_config.json')
        calls = dict((x['at'], x) for x in self.rec['refs'])
        self.assertEqual(calls['0x2c7ef06']['relative_word_at_ref'], '0x15027d0')
        self.assertEqual(calls['0x2c7ef53']['ref'], '0x26a3270')
        self.assertEqual(calls['0x2c7eea7']['relative_word_at_ref'], '0x64f06c0')

    def test_layout_proof_both_instances(self) -> None:
        m = self.rec['layout_match']
        self.assertEqual(m['node_fn'], dict(interval='80', last_check='88', reloads='104', mtime='112'))
        self.assertEqual(m['node_sibling'], dict(interval='56', last_check='64', reloads='80', mtime='88'))
        self.assertTrue(m['fixed_offset_fn'] and m['fixed_offset_sibling'])
        self.assertFalse(m['naive_fn'] or m['naive_sibling'] or m['u64_fn'])

    def test_offline_log_carries_numbers(self) -> None:
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('check: records.json reproduces', log)
        self.assertIn('with stack offsets masked 135 / 143', log)
        self.assertEqual(sum(1 for x in log.splitlines() if 'insns-matched(stack masked)' in x), 24)

    def test_sibling_format_args_from_node(self) -> None:
        e = verify.Elf((verify.ROOT / verify.TARGET_REL).read_bytes())
        t = e.read(0x43EC01, 33)
        self.assertEqual((t[:3], t[3:26], t[26:28], t[28:33]), (bytes.fromhex('c0c017'), b'/file_mod_time_tracker/', bytes.fromhex('c005'), b'.json'))
        self.assertEqual(e.read(0x453AA0, 16), (1).to_bytes(8, 'little') + bytes(8))
        self.assertEqual(e.relative[0x63FC0F8], 0x4659BF)
        self.assertEqual(e.read(0x4659BF, 12), b'firewall_ips')

    def test_libcrate_log_and_sources(self) -> None:
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('size 601/613 positional-masked-equal 116 insns-matched 132/143 (stack masked 136/143)', log)
        self.assertIn('size 589/595 positional-masked-equal 86 insns-matched 128/134 (stack masked 132/134)', log)
        self.assertIn("text 'firewall_ips'", log)
        lib = (PACKET / 'harness' / 'ncl' / 'src' / 'lib.rs').read_text(encoding='utf-8')
        self.assertIn('pub(crate) fn build_mode', lib)
        self.assertIn('/file_mod_time_tracker/', lib)


if __name__ == '__main__':
    unittest.main()
