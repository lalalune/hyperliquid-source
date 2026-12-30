import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-relro-vtable-unwind-audit'


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        'i8595_relro_unwind_audit', PACKET_DIR / 'relro_unwind_audit.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595RelroVtableUnwind115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-relro-vtable-unwind-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'records.json', 'relro_unwind_audit.py'])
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

    def test_live_static_elf_matches_committed_ground_truth(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        live_static, fdes, dr_text_fdes = audit.analyze_target_static(
            REPO_ROOT / audit.TARGET_REL
        )
        audit.assert_static_invariants(live_static)
        self.assertEqual(live_static, committed['static_elf_ground_truth'])

        xref = audit.cross_reference_byte_windows(REPO_ROOT, fdes, dr_text_fdes)
        snap = committed['byte_windows_cross_reference_snapshot']
        # C++ personality CIE 0x730230 stays 100% matched; total coverage is monotonic
        self.assertEqual(xref['per_cie_coverage']['0x730230']['unmatched_fdes'], 0)
        self.assertGreaterEqual(
            xref['registered_node115_windows'], snap['registered_node115_windows']
        )

    def test_cross_reference_counts_sharded_windows(self):
        import json
        import tempfile

        # Since the registry was sharded, research/byte-windows.json lists
        # shards and keeps only a few windows inline.
        def window(start, target='node115', **extra):
            return dict(id=f'w-{start:x}', target=target, start=start, end=start + 16, **extra)

        cie = 0x730230
        fdes = [(a, a + 16, cie, None) for a in (0x1000, 0x2000, 0x3000, 0x4000)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'research/byte-windows').mkdir(parents=True)
            shard = dict(schema_version=1, windows=[window(0x1000), window(0x2000, dependency='x'),
                                                    window(0x4000, target='visor')])
            (root / 'research/byte-windows/a.json').write_text(json.dumps(shard))
            index = dict(schema_version=1, shards=['research/byte-windows/a.json'], windows=[window(0x3000)],
                         evidence_sha256={})
            (root / 'research/byte-windows.json').write_text(json.dumps(index))
            xref = audit.cross_reference_byte_windows(root, fdes, {0x2000, 0x4000})
            self.assertEqual(xref['registered_node115_windows'], 3)
            self.assertEqual(xref['registered_first_party_windows'], 2)
            self.assertEqual(xref['data_rel_ro_unique_text_fdes_matched'], 1)
            self.assertEqual(xref['per_cie_coverage']['0x730230']['unmatched_fdes'], 1)
            # An unsharded registry keeps working; a listed shard must exist.
            del index['shards']
            (root / 'research/byte-windows.json').write_text(json.dumps(index))
            self.assertEqual(audit.cross_reference_byte_windows(root, fdes, set())['registered_node115_windows'], 1)
            index['shards'] = ['research/byte-windows/missing.json']
            (root / 'research/byte-windows.json').write_text(json.dumps(index))
            with self.assertRaises(ValueError):
                audit.cross_reference_byte_windows(root, fdes, set())

    def test_negative_corruption_controls_fail_closed(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        controls = audit.run_negative_controls(committed['static_elf_ground_truth'])
        self.assertEqual(len(controls), 6)


if __name__ == '__main__':
    unittest.main()
