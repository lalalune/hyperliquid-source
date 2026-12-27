"""Node #115 L1 collateral move at 0x55817e0."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-collateral-move-55817e0"
if not PACKET.is_dir():
    PACKET = ROOT / PACKET.name
SPEC = importlib.util.spec_from_file_location("move_55817e0_verify", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
DOC = json.loads((PACKET / "evidence.json").read_text())


class CollateralMoveTest(unittest.TestCase):
    def test_comparison(self):
        result, callers, count = V.verify(controls=True)
        self.assertEqual((callers, count), (4, 2577))
        self.assertEqual(result["bytes"], 1226)
        self.assertEqual(result["raw_equal_bytes"], 1174)
        self.assertEqual(result["non_relocation_bytes"], 1166)
        self.assertEqual(result["equal_non_relocation_bytes"], 1166)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_target(self):
        target = DOC["target"]
        self.assertEqual(target["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual((target["va_start"], target["va_end"]), ("0x55817e0", "0x5581caa"))
        self.assertEqual((target["fde_index"], target["fde_va"], target["cie_va"]),
                         (107112, "0xf85afc", "0xca6ed8"))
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

    def test_specific_destinations(self):
        by_role = {}
        for row in DOC["operands"]:
            by_role.setdefault(row["role"], []).append(row["resolved_target"])
        self.assertEqual(by_role["dispatch"], ["0x5609fb0"] * 4)
        self.assertEqual(by_role["transfer"], ["0x5580d10"])
        self.assertEqual(DOC["target"]["direct_callers"],
                         ["0x5583117", "0x55845da", "0x5588e6f", "0x558942a"])

    def test_full_relocation(self):
        # Derive each signed field from the destination, without replaying saved displacements.
        relocated = bytearray(V.read_body_hex(PACKET / "body.hex"))
        for row in DOC["operands"]:
            offset = row["offset"]
            disp = int(row["slot_or_va"], 16) - (0x55817e0 + offset + 4)
            relocated[offset:offset + 4] = disp.to_bytes(4, "little", signed=True)
        self.assertEqual(hashlib.sha256(relocated).hexdigest(),
                         "30719705ca79c9df833ed285d0bcf80f7ba0ec00945fb8fe19bb88ae9bdce553")
        self.assertEqual(DOC["relocated_equal_bytes"], 1226)

    def test_offline_does_not_open_elf(self):
        with patch.object(V, "resolve_target_binary", side_effect=AssertionError):
            V.verify(mode="offline", quiet=True)

    def test_live_requires_elf(self):
        with patch.object(V, "resolve_target_binary", return_value=None):
            with self.assertRaisesRegex(ValueError, "missing node"):
                V.verify(mode="live", quiet=True)

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 11)
        for line in lines:
            digest, path = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
