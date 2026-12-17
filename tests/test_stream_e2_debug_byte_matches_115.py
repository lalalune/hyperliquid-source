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
                           {"windows": {"named": row}}, {"windows": 1, "records": [row]},
                           {"windows": 1, "rows": [row]},
                           {"windows": 1, "rows": [{"start": "0x10f", "size": 17}]}):
                with self.subTest(packet=packet):
                    peer.write_text(json.dumps(packet), encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, "overlap.*peer"):
                        verifier.check_disjointness(own, {})
            for packet in ({"windows": 2, "records": [row]}, {"windows": 0, "rows": [row]},
                           {"windows": 1}, {"windows": 1, "rows": {}}):
                peer.write_text(json.dumps(packet), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "window count"):
                    verifier.check_disjointness(own, {})

    def test_high_rate_probe_is_the_same_compiler_body(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_rates", VERIFY_PY)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        db = v.load_registry(REPO)
        owners = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        local = {int(w["start_va"], 16): w for w in json.loads(RECORDS_PATH.read_bytes())["windows"]}
        peer = PACKET.parent / "RE-001-node115-l1shared-high-rates" / "records.json"
        raw = peer.read_bytes()
        doc = json.loads(raw)
        body = peer.with_name("bodies.bin").read_bytes()
        self.assertEqual(len(doc["records"]), 4)
        for i, r in enumerate(doc["records"]):
            row, owner = local[r["start"]], owners[r["start"]]
            offset = r["source_offset"]
            code = body[offset:offset + row["size"]]

            def matches(data=code, fields=row["relocation_offsets"], registration=owner, evidence=raw):
                built = {row["compiled_section"]: (data, fields)}
                return v.same_rate_body(row, built, peer, i, doc, evidence, registration, db)

            with self.subTest(start=row["start_va"]):
                self.assertTrue(matches())
                self.assertFalse(matches(bytes([code[0] ^ 1]) + code[1:]))
                self.assertFalse(matches(fields=row["relocation_offsets"][1:]))
                self.assertFalse(matches(registration=dict(owner, target_body_sha256="0" * 64)))
                self.assertFalse(matches(registration=dict(owner, id="different-owner")))
                self.assertFalse(matches(registration=dict(owner, relocations={})))
                self.assertFalse(matches(evidence=raw + b" "))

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
