"""Regression: test_foundation_dependency_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_dependency_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/deploc/Cargo.toml', 'probe-src/deploc/src/lib.rs', 'probe-src/hl/z_vendor/chrono/src/datetime/mod.rs', 'probe-src/hl/z_vendor/hashbrown-0.15.2/src/raw/mod.rs', 'probe-src/hl/z_vendor/parking_lot/src/raw_rwlock.rs', 'probe-src/hl/z_vendor/rmp-serde/src/decode.rs', 'probe-src/hl/z_vendor/serde/src/private/de.rs', 'probe-src/hl/z_vendor/serde_core/src/de/value.rs', 'probe-src/hl/z_vendor/serde_core/src/format.rs', 'probe-src/hl/z_vendor/serde_core/src/ser/impls.rs', 'probe-src/hl/z_vendor/serde_json/src/de.rs', 'probe-src/hl/z_vendor/serde_json/src/read.rs', 'probe-src/hl/z_vendor/serde_json/src/ser.rs', 'probe-src/hl/z_vendor/subtle/src/lib.rs', 'probe-src/hl/z_vendor/tokio/src/runtime/context/runtime_mt.rs', 'probe-src/hl/z_vendor/url/src/lib.rs', 'probe-src/rs/library/alloc/src/collections/btree/map.rs', 'probe-src/rs/library/alloc/src/collections/btree/map/entry.rs', 'probe-src/rs/library/alloc/src/collections/btree/navigate.rs', 'probe-src/rs/library/alloc/src/collections/btree/node.rs', 'probe-src/rs/library/alloc/src/collections/vec_deque/mod.rs', 'probe-src/rs/library/core/src/fmt/builders.rs', 'probe-src/rs/library/core/src/slice/index.rs', 'probe-src/rs/library/core/src/slice/memchr.rs', 'probe-src/rs/library/core/src/time.rs', 'probe-src/rs/library/std/src/sync/once.rs', 'probe-src/rs/library/std/src/sys/thread/unix.rs', 'probe-src/rs/library/std/src/thread/functions.rs', 'probe-src/rs/library/std/src/thread/local.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
