import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-alloc-sysroot-provenance'


class AllocSysrootProvenance(unittest.TestCase):
    def test_fresh_scan_equals_committed_output(self):
        out = subprocess.run([sys.executable, str(PACKET / 'provenance.py'), '--check'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn('CHECK OK', out.stdout)

    def test_single_toolchain_and_every_location_resolves(self):
        s = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))
        self.assertEqual(list(s['rustc_hashes_in_binary']), ['59807616e1fa2540724bfbac14d7976d7e4a3860'])
        self.assertIn('rustc version 1.95.0 (59807616e 2026-04-14)', s['comment_section'])
        self.assertEqual(s['location_status_by_crate']['alloc'], {'panic-site': 418})
        for crate, n in s['rust_library_locations_by_crate'].items():
            st = s['location_status_by_crate'][crate]
            self.assertEqual(st.get('panic-site', 0) + st.get('call-index-or-arith', 0), n, crate)
        self.assertEqual(set(s['licence_by_crate'].values()), {'MIT OR Apache-2.0'})
        self.assertEqual(s['optimize_for_size_gated_locations']['core/src/slice/sort/stable/quicksort.rs'], 26)

    def test_shifted_line_controls_fail(self):
        s = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))
        for crate, ctl in s['shifted_line_status_by_crate'].items():
            n = s['rust_library_locations_by_crate'][crate]
            for d in ('-1', '1'):
                hit = ctl.get(d + ' panic-site', 0) + ctl.get(d + ' call-index-or-arith', 0)
                self.assertLess(hit, n * 0.5, (crate, d))


if __name__ == '__main__':
    unittest.main()
