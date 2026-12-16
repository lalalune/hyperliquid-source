import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-009-node115-db-cgu-logic-byte-matches"
)


class TestDbCguLogicByteMatches115(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("4/4 relocation-qualified, 2218 B (1862 raw-equal, 0 100%-raw", res.stdout)
        self.assertIn("storage 4w/2218B", res.stdout)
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



class DbCguLogicByteMatches115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-009-node115-db-cgu-logic-byte-matches', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _L(list):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.check_disjointness(_L([]), _D({}))
        with self.assertRaises(ValueError):
            tool.is_first_party_symbol(_S('db_cgu_logic_x'))
        self.assertTrue(tool.is_first_party_symbol('db_cgu_logic_x'))
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), {})



if __name__ == "__main__":
    unittest.main()
