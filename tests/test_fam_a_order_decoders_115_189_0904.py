"""Regression: test_fam_a_order_decoders_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fam_a_order_decoders_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'lane-a/cgusim.log', 'lane-a/first-diff.py', 'lane-a/levelkey-nz.log', 'lane-a/levelkey-nz6.log', 'lane-a/levelkey-px.log', 'lane-a/levelkey-rows.log', 'lane-a/levelkey.edit', 'lane-a/levelkey.sh', 'lane-a/near-u2.log', 'lane-a/near.log', 'lane-a/near.py', 'lane-a/rows.edit', 'lane-a/tsw-v0.log', 'lane-a/tsw-v1-tail.log', 'lane-a/tsw-v2-v5.log', 'lane-a/tsw.sh', 'lane-a/units.log', 'lane-a/units.py', 'lane-a/v1.edit', 'lane-a/v5.edit', 'lane-a/variants.sh', 'offline.log', 'plan.json', 'state-fields/fields.py', 'state-fields/fields.tsv', 'state-fields/runtime.py', 'state-fields/runtime.txt', 'state/Cargo.lock', 'state/Cargo.toml', 'state/b/Cargo.toml', 'state/b/src/main.rs', 'state/l/Cargo.toml', 'state/l/src/action_variants.rs', 'state/l/src/agents.rs', 'state/l/src/book.rs', 'state/l/src/bridge.rs', 'state/l/src/exch.rs', 'state/l/src/exchange.rs', 'state/l/src/family.rs', 'state/l/src/lib.rs', 'state/l/src/locus.rs', 'state/l/src/misc.rs', 'state/l/src/oracle_hip3.rs', 'state/l/src/records.rs', 'state/l/src/small.rs', 'state/l/src/spot_evm.rs', 'state/l/src/trackers.rs', 'state/l/src/votes.rs', 'state/u/Cargo.toml', 'state/u/src/lib.rs', 'wires/Cargo.lock', 'wires/Cargo.toml', 'wires/jem/Cargo.toml', 'wires/src/lib.rs', 'wires/src/main.rs', 'wires/src/outcome.rs', 'wires/src/payloads.rs', 'wires/src/types.rs', 'wires/u/Cargo.toml', 'wires/u/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
