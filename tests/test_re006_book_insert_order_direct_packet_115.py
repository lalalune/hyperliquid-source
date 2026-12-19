import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-006-node115-book-insert-order-direct-115"

spec = importlib.util.spec_from_file_location("verify_re006_packet", PACKET / "verify_packet.py")
verify_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_mod)


def rewrite_manifest(root, manifest_rel="MANIFEST.sha256"):
    manifest = root / manifest_rel
    lines = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p == manifest:
            continue
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            continue
        rel = str(p.relative_to(root))
        lines.append("%s  %s\n" % (hashlib.sha256(p.read_bytes()).hexdigest(), rel))
    manifest.write_text("".join(lines))


class Re006DirectPacketVerifierTests(unittest.TestCase):
    def copy_packet(self):
        tmp = tempfile.TemporaryDirectory()
        dest = Path(tmp.name) / "packet"
        shutil.copytree(PACKET, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.addCleanup(tmp.cleanup)
        return dest

    def test_manifest_and_verifier_pass(self):
        result = verify_mod.verify_packet(PACKET)
        self.assertTrue(result["ok"], result["failures"])
        self.assertEqual(result["manifest_entries"], 10)
        self.assertEqual(result["f105_manifest_entries"], 5)
        self.assertEqual(result["fixtures"], 10)
        self.assertEqual(result["accepted_fixtures"], 8)
        self.assertEqual(result["rejected_fixtures"], 2)
        self.assertEqual(result["artifact_availability"], "available-hash-verified")
        self.assertEqual(result["native_target_execution"], "not-run-not-authorized")

    def test_manifest_mutation_rejected(self):
        pkt = self.copy_packet()
        readme = pkt / "README.md"
        readme.write_text(readme.read_text() + "\ntampered\n")
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("manifest digest mismatch README.md" in f for f in result["failures"]))

    def test_stale_failed_closed_premise_injected_rejected(self):
        pkt = self.copy_packet()
        readme = pkt / "README.md"
        readme.write_text(readme.read_text() + "\n**FAILED CLOSED at Phase 0**\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("stale FAILED CLOSED" in f for f in result["failures"]))

    def test_native_authorization_mutation_rejected(self):
        pkt = self.copy_packet()
        rec_path = pkt / "records.json"
        rec = json.loads(rec_path.read_text())
        rec["phases"]["native_target_execution"] = "run"
        rec["authorization_boundaries"]["native_target_execution"] = True
        rec["authorization_boundaries"]["target_executable_run"] = True
        rec_path.write_text(json.dumps(rec, indent=2) + "\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("native target execution" in f for f in result["failures"]))
        self.assertTrue(any("not-run-not-authorized" in f for f in result["failures"]))

    def test_f105_manifest_mutation_rejected(self):
        pkt = self.copy_packet()
        target = pkt / "f105" / "direct.log"
        target.write_text(target.read_text() + "tampered\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any(f.startswith("f105: manifest digest mismatch direct.log") for f in result["failures"]))

    def test_elf_payload_rejected(self):
        pkt = self.copy_packet()
        (pkt / "f105" / "injected.bin").write_bytes(b"\x7fELF" + b"\x00" * 16)
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("ELF payload present" in f for f in result["failures"]))

    def test_accepted_rejected_count_mutation_rejected(self):
        pkt = self.copy_packet()
        rec_path = pkt / "records.json"
        rec = json.loads(rec_path.read_text())
        rec["fixture_summary"]["accepted_fixtures"] = 0
        rec["fixture_summary"]["rejected_fixtures"] = 1
        rec_path.write_text(json.dumps(rec, indent=2) + "\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("root accepted/rejected mismatch" in f for f in result["failures"]))


    def test_overlap_audit_mutation_rejected(self):
        pkt = self.copy_packet()
        rec_path = pkt / "records.json"
        rec = json.loads(rec_path.read_text())
        rec["overlap"]["open_pr_path_overlap"] = 1
        rec["overlap"]["open_prs_checked"] = 9
        rec_path.write_text(json.dumps(rec, indent=2) + "\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("open PR checked count mismatch" in f for f in result["failures"]))
        self.assertTrue(any("open PR path overlap must be zero" in f for f in result["failures"]))

    def test_shipping_boundary_mutation_rejected(self):
        pkt = self.copy_packet()
        rec_path = pkt / "records.json"
        rec = json.loads(rec_path.read_text())
        rec["authorization_boundaries"]["issues_or_pr_comments"] = True
        rec["shipping_boundary"]["issues"] = 1
        rec_path.write_text(json.dumps(rec, indent=2) + "\n")
        rewrite_manifest(pkt)
        result = verify_mod.verify_packet(pkt)
        self.assertFalse(result["ok"])
        self.assertTrue(any("authorization boundary issues_or_pr_comments must be false" in f for f in result["failures"]))
        self.assertTrue(any("shipping boundary issues must be zero" in f for f in result["failures"]))


if __name__ == "__main__":
    unittest.main()
