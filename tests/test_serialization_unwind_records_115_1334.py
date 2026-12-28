"""Regression: test_serialization_unwind_records_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serialization_unwind_records_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bulk.py', 'collect.py', 'hook.py', 'lastfde.py', 'offline.log', 'packets.txt', 'padding.py', 'padding.tsv', 'position.py', 'positions.tsv', 'records.json', 'results.tsv', 'unwind.py', 'variant.py', 'variants/block-record-writers-records.rs', 'variants/client-owners-client.rs', 'variants/client-specialization-client.rs', 'variants/codec-wave4-peer_entry.rs', 'variants/codec-wave5-abci_greeting.rs', 'variants/drop-and-vec-decode-wave1-bincode_fork.rs', 'variants/encode-to-vec-val-app.rs', 'variants/evmkvs-decode-from-slice-main.rs', 'variants/greeting-hash-greeting.rs', 'variants/header-inline-address-replay.py', 'variants/proof-block-block.rs', 'variants/qc-inline-votes-qc.rs', 'variants/shared-blob-shared.rs', 'variants/signed-bundle-bundle.rs', 'variants/u8x2048-inline-usize-pair-decode-main.rs', 'variants/vec-decode-bincode_fork.rs', 'variants/vec-decode-types_crate.rs', 'variants/vec-u8-decode-232bd60-main.rs', 'variants/vec-writer-twins-chunks.rs']", src)
if __name__ == "__main__":
    unittest.main()
