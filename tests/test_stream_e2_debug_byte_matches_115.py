"""Regression tests for RE-007-node115-stream-e2-debug-byte-matches."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-007-node115-stream-e2-debug-byte-matches"
VERIFY_PY = PACKET / "verify.py"
RECORDS_PATH = PACKET / "records.json"


class TestStreamE2DebugByteMatches115(unittest.TestCase):
    def test_verify_self_test_passes_and_summary_matches(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_PY), "--self-test"],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 36/36 relocation-qualified", proc.stdout)
        rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rec["summary"]["window_count"], 36)
        self.assertEqual(rec["summary"]["total_bytes"], 8901)
        self.assertEqual(
            set(rec["summary"]["by_component"].keys()),
            {"risk", "vaults", "l1-shared", "action-wire", "exchange"},
        )

    def test_counted_and_named_peer_windows_still_reject_overlap(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_verifier", VERIFY_PY)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        own = [{"start_va": "0x100", "end_va": "0x110", "label": "local"}]
        row = {"start": 0x10f, "end": 0x120}
        with tempfile.TemporaryDirectory() as tmp:
            verifier.REPO = Path(tmp)
            verifier.BYTE_WINDOWS_PATH = Path(tmp) / "byte-windows.json"
            peer = Path(tmp) / "research/work-items/peer/records.json"
            peer.parent.mkdir(parents=True)
            for packet in ([row], {"windows": [row]}, {"records": [row]},
                           {"windows": {"named": row}}, {"windows": 1, "records": [row]}):
                with self.subTest(packet=packet):
                    peer.write_text(json.dumps(packet), encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, "overlap.*peer"):
                        verifier.check_disjointness(own, {})
            peer.write_text(json.dumps({"windows": 2, "records": [row]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "window count"):
                verifier.check_disjointness(own, {})

    def test_manifest_and_forbid_unsafe(self) -> None:
        src = (PACKET / "main.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=str(PACKET),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


if __name__ == "__main__":
    unittest.main()
