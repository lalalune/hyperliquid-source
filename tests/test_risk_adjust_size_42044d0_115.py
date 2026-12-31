"""RE-007. Static node #115 position size adjustment, 0x42044d0."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-adjust-size-42044d0"
SPEC = importlib.util.spec_from_file_location("risk_adjust_size_115", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class AdjustSize115(unittest.TestCase):
    def test_committed_body(self):
        result = V.verify()
        self.assertEqual(result["bytes"], 946)
        self.assertEqual(result["raw_equal_bytes"], 900)
        self.assertEqual(result["non_relocation_bytes"], 894)
        self.assertEqual(result["equal_non_relocation_bytes"], 894)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_reject_corruption(self):
        body = (PACKET / "body.bin").read_bytes()
        obj = json.loads((PACKET / "evidence.json").read_text())["object"]
        self.assertEqual(V.controls(body, obj),
                         dict(literal_flips=894, operand_flips=52, structural=9))
        self.assertEqual(len(obj["relocations"]), 13)
        self.assertIsNone(obj["lsda"])
        self.assertEqual(obj["cfa"], V.FDE_BYTES[17:].hex())

    def test_binding_and_frame_identity(self):
        self.assertEqual((V.START, V.END, V.FDE), (0x42044D0, 0x4204882, 0xE89054))
        self.assertEqual(V.CALL, 0x4474F69)
        self.assertEqual([dst for _, k, _, dst in V.BINDINGS if k == 4],
                         [0x3CD25C0, 0x420ADB0, 0x3708E80, 0x4546900, 0x4206F70, 0x44831A0])
        self.assertEqual(V.SHA, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(V.BODY_SHA, "3beb23a2fbe2e408cb707ebccdcfc22e7c7fcdc0d4aecc2bd5f20e52a3448ebc")

    def test_pointer_is_never_live_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hl-node"
            path.write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
            with patch.object(V, "NODE", path), patch.dict(os.environ, {"HL_NODE_115_BIN": ""}):
                self.assertIsNone(V.node_path())
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                V.live(path)

    def test_manifest_and_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-adjust-size-42044d0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/map.rs', 'offline.log', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        lock = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("source =", lock)


if __name__ == "__main__":
    unittest.main()
