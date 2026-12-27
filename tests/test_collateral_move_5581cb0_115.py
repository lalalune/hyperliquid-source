"""Node #115 L1 collateral move at 0x5581cb0."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-collateral-move-5581cb0"
SPEC = importlib.util.spec_from_file_location("move_5581cb0_verify", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
DOC = json.loads((PACKET / "evidence.json").read_text())


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class CollateralMoveTest(unittest.TestCase):
    def test_comparison(self):
        result, callers, count = V.verify(controls=True)
        self.assertEqual((callers, count), (4, 1238))
        self.assertEqual(result["bytes"], 1226)
        self.assertEqual(result["raw_equal_bytes"], 1174)
        self.assertEqual(result["non_relocation_bytes"], 1166)
        self.assertEqual(result["equal_non_relocation_bytes"], 1166)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_target(self):
        target = DOC["target"]
        self.assertEqual(target["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual((target["va_start"], target["va_end"]), ("0x5581cb0", "0x558217a"))
        self.assertEqual((target["fde_index"], target["fde_va"], target["cie_va"]),
                         (107113, "0xf85b48", "0xca6ed8"))
        self.assertIsNone(target["lsda"])
        self.assertFalse(DOC["registered_in_byte_windows"])

    def test_object(self):
        compiled = DOC["compiled"]
        self.assertEqual(len(compiled["cfa_ops"]), 34)
        self.assertFalse(compiled["has_lsda"])
        self.assertEqual([r["kind"] for r in compiled["relocations"]], [4]*5 + [9] + [4]*9)
        self.assertEqual(DOC["operands"][5]["resolved_target"], "0x369b360")
        self.assertEqual(hashlib.sha256(V.read_body_hex(PACKET / "body.hex")).hexdigest(),
                         compiled["body_sha256"])

    def test_offline_does_not_open_elf(self):
        with patch.object(V, "resolve_target_binary", side_effect=AssertionError):
            V.verify(mode="offline", quiet=True)

    def test_live_requires_elf(self):
        with patch.object(V, "resolve_target_binary", return_value=None):
            with self.assertRaisesRegex(ValueError, "missing node"):
                V.verify(mode="live", quiet=True)

    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
