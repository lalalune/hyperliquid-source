"""Unit tests and negative corruption controls for RE-010-node115-timed-recording-wrappers-wave2."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-timed-recording-wrappers-wave2"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


def load_verify():
    spec = importlib.util.spec_from_file_location("tr_w2_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TimedRecordingWrappersWave2Test(unittest.TestCase):
    def test_manifest_and_fresh_rebuild_match(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected_hex, rel_name = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel_name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected_hex, f"manifest mismatch for {rel_name}")

        mod = load_verify()
        img = X.load_image()
        blob, doc, _ = mod.build_all(img)
        self.assertEqual((PACKET / "rebuilt.hex").read_text(), blob.hex() + "\n")
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), doc)
        self.assertEqual(len(doc["records"]), 68)
        self.assertEqual(sum(r["size"] for r in doc["records"]), 146002)

    def test_negative_corruption_controls_rejected(self) -> None:
        mod = load_verify()
        img = X.load_image()
        entries = mod.load_entries()
        doc = json.loads((PACKET / "records.json").read_text())
        rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

        r0 = doc["records"][0]
        body0 = bytearray(rebuilt[r0["source_offset"] : r0["source_offset"] + r0["source_length"]])
        ent0 = entries[(r0["copy"], r0["index"])]
        bind0 = mod.ACTION_BINDINGS[(r0["copy"], r0["index"])]

        # Control 1: flip a non-relocation byte -> must fail.
        bad_body = bytearray(body0)
        bad_body[0] ^= 0x01
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, r0["copy"], r0["build_group"], r0["index"], ent0, r0["symbol"],
                               bytes(bad_body), r0["relocations"], bind0)

        # Control 2: swap expected action handler VA -> must fail (Rule H non-interchangeability).
        bad_bind = {k: (v ^ 0x10) for k, v in bind0.items()}
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, r0["copy"], r0["build_group"], r0["index"], ent0, r0["symbol"],
                               bytes(body0), r0["relocations"], bad_bind)

        # Control 3: cross-copy check2 / layout mismatch (timed body vs recording wrapper) -> must fail.
        rec_ent0 = entries[("recording", r0["index"])]
        with self.assertRaises(ValueError):
            mod.verify_wrapper(img, "timed", r0["build_group"], r0["index"], rec_ent0, r0["symbol"],
                               bytes(body0), r0["relocations"], bind0)

    def test_windows_registered_and_pinned(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            self.assertIn(r["id"], by_id, f"missing registered window {r['id']}")
            w = by_id[r["id"]]
            self.assertEqual(w["start"], r["start"])
            self.assertEqual(w["end"], r["end"])


if __name__ == "__main__":
    unittest.main()
