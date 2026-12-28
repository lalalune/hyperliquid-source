import hashlib
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-records"


class SerializationUnwindRecords115Tests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-unwind-records/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bulk.py', 'collect.py', 'hook.py', 'lastfde.py', 'offline.log', 'packets.txt', 'padding.py', 'padding.tsv', 'position.py', 'positions.tsv', 'records.json', 'results.tsv', 'unwind.py', 'variant.py', 'variants/block-record-writers-records.rs', 'variants/client-owners-client.rs', 'variants/client-specialization-client.rs', 'variants/codec-wave4-peer_entry.rs', 'variants/codec-wave5-abci_greeting.rs', 'variants/drop-and-vec-decode-wave1-bincode_fork.rs', 'variants/encode-to-vec-val-app.rs', 'variants/evmkvs-decode-from-slice-main.rs', 'variants/greeting-hash-greeting.rs', 'variants/header-inline-address-replay.py', 'variants/proof-block-block.rs', 'variants/qc-inline-votes-qc.rs', 'variants/shared-blob-shared.rs', 'variants/signed-bundle-bundle.rs', 'variants/u8x2048-inline-usize-pair-decode-main.rs', 'variants/vec-decode-bincode_fork.rs', 'variants/vec-decode-types_crate.rs', 'variants/vec-u8-decode-232bd60-main.rs', 'variants/vec-writer-twins-chunks.rs'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 34)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_reproduce_results(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "unwind.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("check: 192 codecs, 192 records, 0 disagreements; "
                      "equal=192\n", out.stdout)
        self.assertIn("is detected", out.stdout)

    def test_padding_is_on_the_compiled_side(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "padding.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("padding rows: 0; compiled side padded with all other fields equal: 0; "
                      "#115 FDE not last in its object: 0", out.stdout)
        self.assertIn("judged padded", out.stdout)


    def test_padding_codecs_are_last_in_their_objects(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "position.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("padding rows: 0; compiled FDE last in its object: 0; "
                      "objects with exactly one padded FDE: 0", out.stdout)

    @unittest.skipUnless(shutil.which("rustc"), "rustc not installed")
    def test_last_fde_padding_control(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "lastfde.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("keep unwind fields that differ: cfa", out.stdout)
        self.assertIn("difference 4 B, trimmed equal: True", out.stdout)
        self.assertIn("follow from being last in the object", out.stdout)


if __name__ == "__main__":
    unittest.main()
