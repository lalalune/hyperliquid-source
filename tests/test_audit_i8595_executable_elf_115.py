import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-executable-elf-audit'


def _load_elf_audit():
    spec = importlib.util.spec_from_file_location('i8595_elf_audit', PACKET_DIR / 'elf_audit.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


elf_audit = _load_elf_audit()


class TestAuditI8595ExecutableElf115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-executable-elf-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'elf_audit.py', 'offline.log'])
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

    def test_live_target115_elf_matches_committed_ground_truth(self):
        committed = elf_audit.load_json(PACKET_DIR / 'comparison.json')
        live = elf_audit.parse_elf(REPO_ROOT / elf_audit.TARGET_REL, compute_sha256=True)
        elf_audit.assert_target_invariants(live)
        elf_audit.assert_rebuilt_invariants(committed['rebuilt_hl_node_snapshot'])
        self.assertEqual(live, committed['target_115'])
        self.assertEqual(live['unwind']['fde_count'], 135313)
        self.assertEqual(live['dynamic']['dt_relacount'], 59534)
        self.assertEqual(live['dynamic']['init_array_entries'], 168)
        self.assertEqual(live['verneed_total_versions'], 53)
        # Every R_X86_64_RELATIVE relocation offset & addend resolves inside known non-TLS sections
        rel = live['relocations']['.rela.dyn']
        self.assertNotIn('<outside>', rel['relative_r_offset_sections'])
        self.assertNotIn('<outside>', rel['relative_r_addend_sections'])
        self.assertEqual(sum(rel['relative_r_offset_sections'].values()), 59534)
        self.assertEqual(sum(rel['relative_r_addend_sections'].values()), 59534)

    def test_negative_corruption_controls_fail_closed(self):
        committed = elf_audit.load_json(PACKET_DIR / 'comparison.json')
        controls = elf_audit.run_negative_controls(committed['target_115'])
        self.assertEqual(len(controls), 6)


if __name__ == '__main__':
    unittest.main()
