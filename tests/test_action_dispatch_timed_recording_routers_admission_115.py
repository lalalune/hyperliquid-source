"""Unit tests and negative corruption controls for RE-010-node115-timed-recording-routers-and-admission."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-timed-recording-routers-and-admission"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


def load_verify():
    spec = importlib.util.spec_from_file_location("tr_routers_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TimedRecordingRoutersAndAdmission115Test(unittest.TestCase):
    def test_manifest_and_fresh_rebuild_match(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'})
        for line in lines:
            expected_hex, rel_name = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel_name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected_hex, f"manifest mismatch for {rel_name}")

        mod = load_verify()
        img = X.load_image()
        blob, doc, _ = mod.build_all(img)
        self.assertEqual((PACKET / "rebuilt.hex").read_text(), blob.hex() + "\n")
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), doc)
        self.assertEqual(len(doc["records"]), 5)
        self.assertEqual(sum(r["size"] for r in doc["records"]), 8307)

    def test_negative_corruption_controls_rejected(self) -> None:
        mod = load_verify()
        img = X.load_image()
        rec_doc = json.loads((PACKET / "records.json").read_text())
        rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())
        r0 = rec_doc["records"][0]
        body0 = bytearray(rebuilt[r0["rebuilt_offset"]:r0["rebuilt_offset"] + r0["rebuilt_length"]])
        targets0 = [rel["target_va"] for rel in r0["relocations"]]

        # Control 1: flip a non-relocation prologue byte -> must raise ValueError.
        bad_body = bytearray(body0)
        bad_body[0] ^= 0x01
        with self.assertRaises(ValueError):
            mod.verify_body(img, r0["start"], r0["end"], bytes(bad_body), r0["relocations"], targets0, r0["table_va"])

        # Control 2: swap a relocation target VA -> must raise ValueError.
        bad_targets = list(targets0)
        bad_targets[0] ^= 0x10
        with self.assertRaises(ValueError):
            mod.verify_body(img, r0["start"], r0["end"], bytes(body0), r0["relocations"], bad_targets, r0["table_va"])

    def test_windows_registered_and_pinned(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        rec_doc = json.loads((PACKET / "records.json").read_text())
        for r in rec_doc["records"]:
            self.assertIn(r["id"], by_id, f"missing registered window {r['id']}")
            w = by_id[r["id"]]
            self.assertEqual(w["start"], r["start"])
            self.assertEqual(w["end"], r["end"])


if __name__ == "__main__":
    unittest.main()
