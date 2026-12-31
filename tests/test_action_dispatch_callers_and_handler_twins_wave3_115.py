"""Tests for RE-010-node115-callers-and-handler-twins-wave3 (8 #115 FDEs, +9,108 B)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-callers-and-handler-twins-wave3"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("w3_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestActionDispatchCallersAndHandlerTwinsWave3(unittest.TestCase):
    def test_manifest_and_static_verification(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-callers-and-handler-twins-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, rel)
        mod = _load_verifier()
        node = mod.d.read_target(mod.NODE.read_bytes())
        saved = json.loads((PACKET / "records.json").read_text())
        blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())
        self.assertEqual(len(saved["records"]), 8)
        self.assertEqual(len(blob), 9108)
        self.assertEqual(saved["total_relocations"], 91)
        for spec, rec in zip(mod.SPECS, saved["records"], strict=True):
            body = blob[rec["offset"]:rec["offset"] + rec["length"]]
            rels = [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in rec["relocations"]]
            out = mod.verify_record(spec, body, rels, rec["symbol"], node)
            self.assertEqual(out["target_body_sha256"], rec["target_body_sha256"])

    def test_fresh_deterministic_offline_rebuild(self):
        mod = _load_verifier()
        node = mod.d.read_target(mod.NODE.read_bytes())
        saved = json.loads((PACKET / "records.json").read_text())
        built = mod.build_all()
        blob = bytearray()
        for spec, rec in zip(mod.SPECS, saved["records"], strict=True):
            body, rels, sym = built[spec[0]]
            out = mod.verify_record(spec, body, rels, sym, node)
            self.assertEqual(out["source_body_sha256"], rec["source_body_sha256"])
            blob.extend(body)
        self.assertEqual(mod.d.digest(bytes(blob)), saved["rebuilt_sha256"])

    def test_negative_corruption_and_rule_h_controls(self):
        mod = _load_verifier()
        node = mod.d.read_target(mod.NODE.read_bytes())
        saved = json.loads((PACKET / "records.json").read_text())
        blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())
        spec = mod.SPECS[3]  # recording-wrapped-caller-55f4760
        rec = saved["records"][3]
        body = blob[rec["offset"]:rec["offset"] + rec["length"]]
        rels = [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in rec["relocations"]]

        # Control 1: single-byte non-relocation flip rejected
        bad_body = bytearray(body)
        bad_body[0] ^= 0x01
        with self.assertRaises(ValueError):
            mod.verify_record(spec, bytes(bad_body), rels, rec["symbol"], node)

        # Control 2: Rule-H wrong relocation target VA rejected
        bad_spec = (spec[0], spec[1], spec[2], spec[3], [
            (p, k, s, dest + 4 if i == 0 else dest) for i, (p, k, s, dest) in enumerate(spec[4])
        ])
        with self.assertRaises(ValueError):
            mod.verify_record(bad_spec, body, rels, rec["symbol"], node)

        # Control 3: wrong symbol binding rejected
        bad_rels = [(p, k, "wrong_symbol" if i == 0 else s, a) for i, (p, k, s, a) in enumerate(rels)]
        with self.assertRaises(ValueError):
            mod.verify_record(spec, body, bad_rels, rec["symbol"], node)


if __name__ == "__main__":
    unittest.main()
