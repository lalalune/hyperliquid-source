import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-009-node115-abci-closure"
)


class TestAbciClosure115(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("4/4 l1/src/abci files, 57/57 Locations, 41/41 FDEs (89230 B)", res.stdout)
        self.assertIn("4/4 negative controls rejected", res.stdout)

    def test_manifest_sha256(self) -> None:
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)



class AbciClosure115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-009-node115-abci-closure', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.count_abci_src_locations(_B(b'\x00' * 64), _D({'.rodata': (0, 0, 0), '.data.rel.ro': (0, 0, 0), '.rela.dyn': (0, 0, 0)}))
        with self.assertRaises(ValueError):
            tool.verify_records(_D({}), b'\x00' * 64, {}, {})
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), {})
        self.assertEqual(tool.count_abci_src_locations(b'\x00' * 64, {'.rodata': (0, 0, 0), '.data.rel.ro': (0, 0, 0), '.rela.dyn': (0, 0, 0)}), (0, set()))



if __name__ == "__main__":
    unittest.main()
