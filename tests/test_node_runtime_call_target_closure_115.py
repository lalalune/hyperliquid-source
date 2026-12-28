"""RE-012 node-runtime call-target closure (issue 3927): targets.tsv lists every function that a counted node-runtime
function calls, jumps to or takes the address of, and an independent objdump decode agrees with it."""
import hashlib
import csv
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-call-target-closure"
COLS = ("target_va", "size", "counted_callers", "inventory_set")


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class NodeRuntimeCallTargetClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, str(PACKET / "calltargets.py"), "--out", cls.tmp.name], check=True, cwd=ROOT,
                       capture_output=True)
        cls.out = Path(cls.tmp.name)
        cls.rows = list(csv.DictReader((cls.out / "targets.tsv").open(), delimiter="\t"))
        cls.committed = list(csv.DictReader((PACKET / "targets.tsv").open(), delimiter="\t"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_binary_columns_reproduce(self):
        self.assertEqual([tuple(r[c] for c in COLS) for r in self.rows],
                         [tuple(r[c] for c in COLS) for r in self.committed])
        self.assertEqual(len(self.committed), 2392)

    def test_classes_only_move_towards_registered(self):
        order = {"unregistered": 0, "registered": 1, "counted": 1}
        for new, old in zip(self.rows, self.committed):
            if old["class"] == "counted":
                self.assertEqual(new["class"], "counted", old["target_va"])
            self.assertGreaterEqual(order[new["class"]], order[old["class"]], old["target_va"])

    def test_committed_summary_matches_committed_table(self):
        s = json.loads((PACKET / "summary.json").read_text())
        for cls in ("counted", "registered", "unregistered"):
            rows = [r for r in self.committed if r["class"] == cls]
            self.assertEqual(s["by_class"][cls], {"targets": len(rows), "bytes": sum(int(r["size"]) for r in rows)})

    @unittest.skipUnless(shutil.which("objdump"), "GNU objdump not installed")
    def test_objdump_decode_agrees(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("disagreements 0", p.stdout)
        self.assertIn("control drop caller of 0x14994f0: detected", p.stdout)

    def test_packet_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
