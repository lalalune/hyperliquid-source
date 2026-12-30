"""Regression: test_i11362_lower_va_owners_w1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11362_lower_va_owners_w1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'abci-lead-moves.log', 'abci_moves.py', 'agreed-vaults-moves.tsv', 'agreed_vaults_moves.py', 'blind-promoted.tsv', 'blind.py', 'blind.tsv', 'bridge-lead-moves.log', 'bridge_moves.py', 'decode.py', 'dex-registry-inventory.tsv', 'double-claims.tsv', 'exchange-lead-moves.log', 'exchange_moves.py', 'features.py', 'gaps.tsv', 'info-api-lead-moves.log', 'info_api_moves.py', 'l1-shared-lead-moves.log', 'l1_shared_moves.py', 'label-review.tsv', 'label_review.py', 'labels.py', 'largest.tsv', 'move-review-2.tsv', 'move-review.tsv', 'moved-windows.tsv', 'moved.py', 'node-runtime-lead-moves.log', 'node_runtime_moves.py', 'offline.log', 'orderbook-lead-moves.log', 'orderbook_moves.py', 'owners-patch.tsv', 'owners.py', 'owners.tsv.gz', 'payload-evidence.tsv', 'per-owner.tsv', 'proposed-moves.tsv', 'risk-lead-moves.log', 'risk_moves.py', 'slice1-dep-conflicts.tsv', 'slice1-drop-glue.tsv', 'slice1-lower-double-claims.tsv', 'slice1-lower-owners.log', 'slice1-lower-registered-unknowns.tsv', 'slice1-lower-summary.json', 'slice1-lower-unregistered-unknowns.tsv', 'slice1-other-component.tsv', 'slice1-settlements.log', 'slice1-type-settlements.tsv', 'slice1_lower_owners.py', 'slice1_settlements.py', 'storage-lead-moves.log', 'storage_moves.py', 'summary.json', 'suspects.py', 'suspects.tsv', 'tag-moves.tsv', 'tag_moves.py', 'tracker-serializers.tsv', 'transport-lead-moves.log', 'type-owners.tsv', 'type-rulings.tsv', 'type_table.py']", src)
if __name__ == "__main__":
    unittest.main()
