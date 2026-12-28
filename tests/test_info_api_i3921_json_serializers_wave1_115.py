"""Tests for RE-011-i3921-info-api-json-serializers-wave1-115 (Node #115)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-011-i3921-info-api-json-serializers-wave1-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("verify_info_api_b17", PACKET_DIR / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestInfoApiJsonSerializersWave1115(unittest.TestCase):
    def test_manifest_and_pinned_verification(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3921-info-api-json-serializers-wave1-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'comparison.json', 'src/lib.rs', 'src/main.rs', 'verify.py'])
        manifest_path = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest_path.is_file())
        entries = [line.strip() for line in manifest_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(entries), 8)
        for line in entries:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"manifest mismatch for {rel}")

        mod = _load_verifier()
        ctx = mod.load_node115_context()
        res = mod.verify_pinned(ctx)
        summary = res["summary"]
        self.assertEqual(summary["windows_total"], 14)
        self.assertEqual(summary["windows_raw_equal"], 10)
        self.assertEqual(summary["bytes_total"], 4755)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(summary["relocations_total"], 129)
        self.assertEqual(summary["relocations_placed"], 124)
        self.assertEqual(summary["raw_equal_bytes"], 4735)

    def test_zero_overlap_and_provenance(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT)
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["target_sha256"], TARGET_SHA256)
        self.assertEqual(comp["component"], "info-api")
        self.assertEqual(comp["issue"], 3921)
        self.assertNotIn("python_version", comp)

        reg_spans = []
        for w in reg.get("windows", []):
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            reg_spans.append((s, e, str(w["id"])))

        seen = []
        for w in comp["windows"]:
            s, e = int(w["start"], 16), int(w["end"], 16)
            self.assertEqual(e - s, w["size"])
            for ps, pe, pid in seen:
                self.assertFalse(ps < e and pe > s, f"internal overlap {w['id']} vs {pid}")
            seen.append((s, e, w["id"]))
            for rs, re_, rid in reg_spans:
                if rs == s and re_ == e:
                    continue
                self.assertFalse(rs < e and re_ > s, f"partial overlap with registered {rid}")

    def test_negative_controls(self) -> None:
        mod = _load_verifier()
        ctx = mod.load_node115_context()
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        neg = mod.run_negative_controls(comp, ctx)
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["shift_4b_failed"], 14)
        self.assertEqual(neg["bitflip_1b_failed"], 14)
        self.assertEqual(neg["reloc_shift_8b_failed"], 124)
        self.assertEqual(neg["reloc_shift_8b_total"], 124)


if __name__ == "__main__":
    unittest.main()
