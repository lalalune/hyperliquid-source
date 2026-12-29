"""RE-001: node #115 FundingTracker::funding_rate (0x44d8590, 1,151 B, NO-LSDA)."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-funding-rate-44d8590"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("funding_rate_44d8590_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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

class FundingRate44d8590Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 1151)
        self.assertEqual(res["non_relocation_bytes"], 1059)
        self.assertEqual(res["equal_non_relocation_bytes"], 1059)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertEqual(rejected, 9)

    def test_fake_lfs_pointer_rejected_as_offline(self):
        with tempfile.NamedTemporaryFile("wb", delete=False) as tf:
            tf.write(b"version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 105896032\n")
            fake_path = tf.name
        old_env = os.environ.get("HL_NODE_115_BIN")
        try:
            os.environ["HL_NODE_115_BIN"] = fake_path
            default_bin = ROOT / "artifacts/node/115/hl-node"
            if not (default_bin.is_file() and default_bin.stat().st_size > 1024):
                self.assertIsNone(self.verifier.resolve_target_binary())
        finally:
            if old_env is None:
                os.environ.pop("HL_NODE_115_BIN", None)
            else:
                os.environ["HL_NODE_115_BIN"] = old_env
            os.unlink(fake_path)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x44d8590")
        self.assertEqual(self.doc["target"]["va_end"], "0x44d8a0f")
        self.assertEqual(self.doc["target"]["bytes"], 1151)
        self.assertEqual(self.doc["target"]["fde_index"], 81824)
        self.assertEqual(self.doc["target"]["fde_va"], "0xec2510")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["got_slot"], "0x64e7898")
        self.assertEqual(self.doc["target"]["direct_call_sites"], [])
        self.assertEqual(self.doc["target"]["indirect_call_sites"], ["0x2bdfcdc", "0x54aa05c", "0x54b6a9c"])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["no_lsda"])
        self.assertTrue(self.doc["rodata_equal"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(self.doc["compiled"]["external_crates"], 0)
        self.assertEqual(self.doc["compiled"]["llvm_args"], [])
        self.assertTrue(self.doc["compiled"]["forbid_unsafe_code"])
        self.assertFalse(self.doc["compiled"]["has_lsda"])
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 23)

    def test_hygiene_no_unsafe_no_external_crates_no_llvm_args(self):
        src = (PACKET / "harness/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        cargo_toml = (PACKET / "harness/Cargo.toml").read_text(encoding="utf-8")
        self.assertNotIn("[dependencies]", cargo_toml)
        cargo_lock = (PACKET / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", cargo_lock)
        verify_src = (PACKET / "verify.py").read_text(encoding="utf-8")
        self.assertNotIn("llvm-args", verify_src)

    def test_manifest_hashes_match(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
