"""RE-001: node #115 l1 TradeDirOverride::to_dir_string (0x45295b0, 1,051 B)."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-trade-dir-override-45295b0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("trade_dir_override_45295b0_verify", PACKET / "verify.py")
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

class TradeDirOverride45295b0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 1051)
        self.assertEqual(res["non_relocation_bytes"], 891)
        self.assertEqual(res["equal_non_relocation_bytes"], 891)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        expected_rejected = 10 if self.verifier.resolve_target_binary() is not None else 8
        self.assertEqual(rejected, expected_rejected)

    def test_lfs_pointer_stub_guard(self):
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "hl-node"
            stub.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 105896032\n", encoding="utf-8")
            old = os.environ.get("HL_NODE_115_BIN")
            old_rel = self.verifier.TARGET_REL
            try:
                os.environ["HL_NODE_115_BIN"] = str(stub)
                self.verifier.TARGET_REL = "__nonexistent_stub_guard__"
                self.assertIsNone(self.verifier.resolve_target_binary())
            finally:
                self.verifier.TARGET_REL = old_rel
                if old is None:
                    os.environ.pop("HL_NODE_115_BIN", None)
                else:
                    os.environ["HL_NODE_115_BIN"] = old

    def test_target_identity_and_hygiene(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x45295b0")
        self.assertEqual(self.doc["target"]["va_end"], "0x45299cb")
        self.assertEqual(self.doc["target"]["bytes"], 1051)
        self.assertEqual(self.doc["target"]["fde_index"], 83054)
        self.assertEqual(self.doc["target"]["fde_va"], "0xeccd7c")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["no_lsda"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 40)
        # Hygiene assertions: #![forbid(unsafe_code)], 0 external crates, 0 -C llvm-args
        for rs in (PACKET / "harness/l1/src/lib.rs", PACKET / "harness/app/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(encoding="utf-8"))
        lock_txt = (PACKET / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("source =", lock_txt)
        verify_txt = (PACKET / "verify.py").read_text(encoding="utf-8")
        self.assertNotIn("llvm-args", verify_txt)

    def test_zero_overlap_in_byte_coverage(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = [
            w["id"] for w in cov.get("windows", [])
            if w.get("target") == "node115"
            and w["start"] < 0x45299CB
            and 0x45295B0 < w["end"]
        ]
        self.assertEqual(overlaps, [])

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
