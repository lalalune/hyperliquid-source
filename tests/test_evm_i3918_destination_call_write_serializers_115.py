"""Tests for RE-011-i3918-evm-destination-call-write-serializers-115 (Node #115)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-011-i3918-evm-destination-call-write-serializers-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("verify_evm_b18", PACKET_DIR / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestEvmDestinationCallWriteSerializers115(unittest.TestCase):
    def test_manifest_and_pinned_verification(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-destination-call-write-serializers-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'comparison.json', 'destination_call.rs', 'verify.py'])
        entries = [l.strip() for l in (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(entries), 5)
        for line in entries:
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), digest, rel)

        mod = _load_verifier()
        ctx = mod.load_node115_context()
        res = mod.verify_pinned(ctx)
        s = res["summary"]
        self.assertEqual(s["windows_total"], 2)
        self.assertEqual(s["bytes_total"], 1002)
        self.assertEqual(s["non_reloc_diffs"], 0)
        self.assertEqual(s["relocations_total"], 32)
        self.assertEqual(s["relocations_placed"], 25)
        self.assertEqual(s["raw_equal_bytes"], 977)

    def test_zero_overlap_and_provenance(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT)
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["target_sha256"], TARGET_SHA256)
        self.assertEqual(comp["component"], "evm")
        self.assertEqual(comp["issue"], 3918)
        self.assertNotIn("python_version", comp)

        reg_spans = [
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
                str(w["id"]),
            )
            for w in reg.get("windows", [])
        ]
        for w in comp["windows"]:
            s, e = int(w["start"], 16), int(w["end"], 16)
            self.assertEqual(e - s, w["size"])
            for rs, re_, rid in reg_spans:
                if rid == w["id"]:
                    continue
                self.assertFalse(rs < e and re_ > s, f"overlap with {rid}")

    def test_negative_controls(self) -> None:
        mod = _load_verifier()
        ctx = mod.load_node115_context()
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        neg = mod.run_negative_controls(comp, ctx)
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["shift_4b_failed"], 2)
        self.assertEqual(neg["bitflip_1b_failed"], 2)
        self.assertEqual(neg["reloc_shift_8b_failed"], 25)
        self.assertEqual(neg["reloc_shift_8b_total"], 25)


if __name__ == "__main__":
    unittest.main()
