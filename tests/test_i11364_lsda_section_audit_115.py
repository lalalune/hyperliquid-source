import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-lsda-section-audit"


def load_verify():
    spec = importlib.util.spec_from_file_location("lsda_section_audit_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLsdaSectionAudit115(unittest.TestCase):
    def test_manifest_and_static_audit(self):
        manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-lsda-section-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'native7.tsv', 'offline.log', 'summary.json', 'verify.py'])
        self.assertTrue(manifest)
        for line in manifest:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

        mod = load_verify()
        target = mod.uc.load_target()
        audit = mod.audit_unwind_sections(target)
        self.assertEqual(audit["total_unwind_section_bytes"], 11786564)
        self.assertEqual(audit["total_unaccounted_bytes"], 0)
        lsda = audit["sections"][".gcc_except_table"]
        self.assertEqual(lsda["referenced_lsdas"], 52682)
        self.assertEqual(lsda["orphaned_lsdas"], 5269)
        self.assertEqual(lsda["referenced_bytes"] + lsda["orphaned_bytes"] + lsda["alignment_zero_bytes"], lsda["size"])

        native = mod.check_native7(target)
        self.assertEqual(native["windows"], 7)
        self.assertEqual(native["fde_bytes"], 188)
        self.assertEqual(native["lsda_bytes"], 4)
        self.assertEqual(native["native_libraries_open_remaining"], 0)

        controls = mod.self_test(target)
        self.assertEqual(len(controls), 6)
        self.assertTrue(all(outcome == "rejected" for _, outcome in controls))


if __name__ == "__main__":
    unittest.main()
