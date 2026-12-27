"""Regression: test_foundation_base_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_base_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/base/Cargo.toml', 'probe-src/base/src/api_secrets.rs', 'probe-src/base/src/api_url.rs', 'probe-src/base/src/bucket_guard.rs', 'probe-src/base/src/build_mode.rs', 'probe-src/base/src/c_guard.rs', 'probe-src/base/src/chain_ext.rs', 'probe-src/base/src/cid.rs', 'probe-src/base/src/crit_msg.rs', 'probe-src/base/src/curl.rs', 'probe-src/base/src/daily_liner.rs', 'probe-src/base/src/data_cache.rs', 'probe-src/base/src/ema_tracker.rs', 'probe-src/base/src/file_mod_time_tracker.rs', 'probe-src/base/src/fodname.rs', 'probe-src/base/src/fu.rs', 'probe-src/base/src/http_client.rs', 'probe-src/base/src/l1_map.rs', 'probe-src/base/src/l1_map/entry.rs', 'probe-src/base/src/lazy_mutex.rs', 'probe-src/base/src/lib.rs', 'probe-src/base/src/liner.rs', 'probe-src/base/src/lock_id.rs', 'probe-src/base/src/log.rs', 'probe-src/base/src/log/handle.rs', 'probe-src/base/src/log/state.rs', 'probe-src/base/src/lu.rs', 'probe-src/base/src/production.rs', 'probe-src/base/src/quorum_policy.rs', 'probe-src/base/src/ren.rs', 'probe-src/base/src/shell.rs', 'probe-src/base/src/short_string.rs', 'probe-src/base/src/singleton_set.rs', 'probe-src/base/src/slack_alert.rs', 'probe-src/base/src/time.rs', 'probe-src/base/src/u.rs', 'probe-src/base/src/wallet.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
