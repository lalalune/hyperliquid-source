"""RE-007. Static node #115 position margin table assignment, 0x4204890."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-set-margin-table-4204890"
SPEC = importlib.util.spec_from_file_location("risk_set_margin_table_115", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class SetMarginTable115(unittest.TestCase):
    def test_committed_body(self):
        result = V.verify()
        self.assertEqual(result["bytes"], 748)
        self.assertEqual(result["raw_equal_bytes"], 710)
        self.assertEqual(result["non_relocation_bytes"], 704)
        self.assertEqual(result["equal_non_relocation_bytes"], 704)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_reject_corruption(self):
        body = (PACKET / "body.bin").read_bytes()
        obj = json.loads((PACKET / "evidence.json").read_text())["object"]
        self.assertEqual(V.controls(body, obj),
                         dict(literal_flips=704, operand_flips=44, structural=9))
        self.assertEqual(len(obj["relocations"]), 11)
        self.assertIsNone(obj["lsda"])
        self.assertEqual(obj["cfa"], V.FDE_BYTES[17:].hex())

    def test_binding_and_frame_identity(self):
        self.assertEqual((V.START, V.END, V.FDE), (0x4204890, 0x4204B7C, 0xE890A0))
        self.assertEqual(V.CALL, 0x447E550)
        self.assertEqual([dst for _, k, _, dst in V.BINDINGS if k == 4],
                         [0x3CD25C0, 0x420ADB0, 0x3708E80, 0x4546900, 0x4206F70, 0x44831A0])
        self.assertEqual(V.SHA, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(V.BODY_SHA, "0a6c0db0d4c2f6331e3e7efa4a3d2995837db1ceae7e790ec124436467ca4a18")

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-set-margin-table-4204890/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/map.rs', 'offline.log', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        lock = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("source =", lock)


if __name__ == "__main__":
    unittest.main()
