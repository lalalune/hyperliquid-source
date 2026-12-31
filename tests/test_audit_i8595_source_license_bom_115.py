import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-source-license-bom'


def _load_audit():
    spec = importlib.util.spec_from_file_location('i8595_sbom_audit', PACKET_DIR / 'audit.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595SourceLicenseBom115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-source-license-bom/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'audit.py', 'bom.json', 'offline.log'])
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 4)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_live_sbom_invariants_and_monotonic_baseline(self):
        snapshot = audit.load_json(PACKET_DIR / 'bom.json')
        live = audit.build_bom(REPO_ROOT)
        audit.assert_bom_invariants(snapshot)
        audit.assert_bom_invariants(live)
        audit.assert_monotonic_against_snapshot(live, snapshot)
        self.assertEqual(live['target']['sha256'], audit.TARGET_SHA256)
        self.assertEqual(live['ownership_reconciliation']['unlisted_src_dirs'], [])
        self.assertEqual(live['hl_node_workspace']['lock_external_sources'], [])
        self.assertEqual(live['manifest_inventory']['first_party_lock_external_sources'], [])
        self.assertEqual(
            live['manifest_inventory']['first_party_missing_explicit_license'], [])
        self.assertEqual(live['proprietary_isolation']['prod_include_bytes_or_str'], [])
        self.assertEqual(live['proprietary_isolation']['prod_artifact_binary_refs'], [])

    def test_only_gated_modules_count_as_tests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'admission').mkdir()
            vectors = root / 'admission/vectors.rs'
            vectors.write_text('')
            for text, expected in (('#[cfg(test)]\nmod vectors;', True), ('mod vectors;', False),
                                   ('#[cfg(test)]\nmod other;\nmod vectors;', False), ('', False)):
                (root / 'admission.rs').write_text(text)
                self.assertEqual(audit.test_only_module(vectors), expected, text)
            (root / 'admission/vectors').mkdir()
            nested = root / 'admission/vectors/cases.rs'
            nested.write_text('')
            vectors.write_text('mod cases;')
            (root / 'admission.rs').write_text('#[cfg(test)]\nmod vectors;')
            self.assertTrue(audit.test_only_module(nested))
            (root / 'admission.rs').write_text('mod vectors;')
            self.assertFalse(audit.test_only_module(nested))

    def test_negative_corruption_controls_fail_closed(self):
        live = audit.build_bom(REPO_ROOT)
        controls = audit.run_negative_controls(live)
        self.assertEqual(len(controls), 9)


if __name__ == '__main__':
    unittest.main()
