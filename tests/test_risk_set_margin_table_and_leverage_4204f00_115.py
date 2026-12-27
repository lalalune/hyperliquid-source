"""RE-007. Static node #115 position margin table and leverage update, 0x4204f00."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-set-margin-table-and-leverage-4204f00"
SPEC = importlib.util.spec_from_file_location("risk_set_margin_table_and_leverage_115", PACKET / "verify.py")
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

class SetMarginTableAndLeverage115(unittest.TestCase):
    def test_committed_body(self):
        result = V.verify()
        self.assertEqual(result["bytes"], 714)
        self.assertEqual(result["raw_equal_bytes"], 681)
        self.assertEqual(result["non_relocation_bytes"], 678)
        self.assertEqual(result["equal_non_relocation_bytes"], 678)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertTrue(result["relocation_qualified"])

    def test_reject_corruption(self):
        body = (PACKET / "body.bin").read_bytes()
        obj = json.loads((PACKET / "evidence.json").read_text())["object"]
        self.assertEqual(V.controls(body, obj),
                         dict(literal_flips=678, operand_flips=36, structural=9))
        self.assertEqual(len(obj["relocations"]), 9)
        self.assertIsNone(obj["lsda"])
        self.assertEqual(obj["cfa"], V.FDE_BYTES[17:].hex())

    def test_binding_and_frame_identity(self):
        self.assertEqual((V.START, V.END, V.FDE), (0x4204F00, 0x42051CA, 0xE89140))
        self.assertEqual(V.CALL, 0x447CBC2)
        self.assertEqual([dst for _, k, _, dst in V.BINDINGS if k == 4],
                         [0x3CD25C0, 0x420ADB0, 0x3708E80, 0x4546900])
        self.assertEqual(V.SHA, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(V.BODY_SHA, "c78a960bcf1b1100c90a7022efc629d690e8a951d3f979ddcb11ad9f1dd43632")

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
        lib_rs = (PACKET / "harness/src/lib.rs").read_text()
        self.assertIn("#![forbid(unsafe_code)]", lib_rs)
        verify_py = (PACKET / "verify.py").read_text()
        self.assertNotIn("llvm-args", verify_py)


if __name__ == "__main__":
    unittest.main()
