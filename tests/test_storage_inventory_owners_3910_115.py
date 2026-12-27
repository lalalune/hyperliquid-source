"""RE-009 #3910: owner-checked storage function inventory for node #115."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-inventory-owners"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"


def load():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("storage_inventory_owners", PACKET / "inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StorageInventoryOwnersTest(unittest.TestCase):
    def test_table_recomputes(self):
        if OWNERS.read_bytes().startswith(b"version https://git-lfs"):
            self.skipTest("owners.tsv.gz is an LFS pointer")
        result = subprocess.run([sys.executable, "-B", str(PACKET / "inventory.py"), "--check"], cwd=ROOT,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        log = (PACKET / "offline.log").read_text().split("\n$ ")[0].split("\n", 1)[1] + "\n"
        self.assertEqual(result.stdout, log)

    def test_rules(self):
        inv = load()
        own = {1: {"owner": "component:storage", "class": "proved"},
               2: {"owner": "component:exchange", "class": "lead"},
               3: {"owner": "component:exchange", "class": "proved"},
               4: {"owner": "sysroot:core", "class": "proved"}}
        win = lambda c, d="": {"component": c, "dependency": d}
        self.assertEqual(inv.decide(1, own, {}), "proved")
        self.assertEqual(inv.decide(2, own, {}), "elsewhere")
        self.assertEqual(inv.decide(2, own, {2: win("storage")}), "lead")
        self.assertEqual(inv.decide(3, own, {3: win("storage")}), "conflict")
        self.assertEqual(inv.decide(1, own, {1: win("storage", "rust-core")}), "upstream")
        self.assertEqual(inv.decide(4, own, {}), "upstream")
        self.assertEqual(inv.decide(1, own, {1: win("evm")}), "elsewhere")
        self.assertEqual(inv.decide(9, own, {}), "undecided")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-inventory-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'inventory.py', 'inventory.tsv', 'offline.log', 'registry.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
