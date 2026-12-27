"""RE-011: node #115 JournaledAccount::sload_concrete_error (0x4e33680..0x4e33eec, +2,156 B)."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-journaled-account-sload-4e33680"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("journaled_account_sload_4e33680_verify", PACKET / "verify.py")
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

class JournaledAccountSload4e33680Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 2156)
        self.assertEqual(res["non_relocation_bytes"], 2132)
        self.assertEqual(res["equal_non_relocation_bytes"], 2132)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertEqual(rejected, 12)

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

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x4e33680")
        self.assertEqual(self.doc["target"]["va_end"], "0x4e33eec")
        self.assertEqual(self.doc["target"]["bytes"], 2156)
        self.assertEqual(self.doc["target"]["fde_index"], 95766)
        self.assertEqual(self.doc["target"]["fde_va"], "0xf2b584")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["got_slot"], "0x64e6d90")
        self.assertEqual(self.doc["target"]["got_callers"], ["0x2977b04", "0x29942fe", "0x2994364"])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["no_lsda"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 6)
        self.assertEqual(self.doc["compiled"]["external_crates"], 0)
        self.assertEqual(self.doc["compiled"]["non_standard_llvm_args"], 0)
        self.assertTrue(self.doc["compiled"]["forbid_unsafe_code_all_crates"])

    def test_no_other_window_overlaps(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = [
            w["id"] for w in cov.get("windows", [])
            if w.get("target") == "node115"
            and (w["start"], w["end"]) != (0x4E33680, 0x4E33EEC)
            and w["start"] < 0x4E33EEC
            and 0x4E33680 < w["end"]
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
