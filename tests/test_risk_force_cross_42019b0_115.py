"""RE-007. Static node #115 position force-cross leverage, 0x42019b0."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-force-cross-42019b0"
SPEC = importlib.util.spec_from_file_location("risk_force_cross_115", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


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

class ForceCrossLeverage115(unittest.TestCase):
    def test_committed_body(self):
        result = V.verify()
        self.assertEqual(result["bytes"], 1044)
        self.assertEqual(result["raw_equal_bytes"], 970)
        self.assertEqual(result["non_relocation_bytes"], 964)
        self.assertEqual(result["equal_non_relocation_bytes"], 964)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_reject_corruption(self):
        body = (PACKET / "body.bin").read_bytes()
        obj = json.loads((PACKET / "evidence.json").read_text())["object"]
        self.assertEqual(V.controls(body, obj),
                         dict(literal_flips=964, operand_flips=80, structural=9))
        self.assertEqual(len(obj["relocations"]), 20)
        self.assertIsNone(obj["lsda"])
        self.assertEqual(obj["cfa"], V.FDE_BYTES[17:].hex())

    def test_binding_and_frame_identity(self):
        self.assertEqual((V.START, V.END, V.FDE), (0x42019B0, 0x4201DC4, 0xE88DD4))
        self.assertEqual(V.CALL, 0x447E41A)
        self.assertEqual([dst for _, k, _, _, dst in V.BINDINGS if k == 4],
                         [0x3CD25C0, 0x420ADB0, 0x3708E80, 0x4546900, 0x4206F70, 0x44831A0])
        self.assertEqual(V.SHA, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(V.BODY_SHA, "1ec107d9af9b29b937893a565a19eef17e4883ee516e1860a1ab31cc4df6a74f")

    def test_pointer_is_never_live_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hl-node"
            path.write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
            with patch.object(V, "NODE", path), patch.dict(os.environ, {"HL_NODE_115_BIN": ""}):
                self.assertIsNone(V.node_path())
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                V.live(path)

    def test_manifest_and_lock(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        lock = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("source =", lock)


if __name__ == "__main__":
    unittest.main()
