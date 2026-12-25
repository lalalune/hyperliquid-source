#!/usr/bin/env python3
"""The same authenticated export listed in another manifest order compares equal."""
import hashlib, os, sys, tempfile, unittest
from pathlib import Path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import evidence_exports as mod

def export(root, order):
    root.mkdir(parents=True)
    rows = []
    for name in order:
        data = ("body of " + name + "\n").encode()
        (root / name).write_bytes(data)
        rows.append(hashlib.sha256(data).hexdigest() + "  " + name)
    (root / "MANIFEST.sha256").write_text("\n".join(rows) + "\n")
    return root / "MANIFEST.sha256"

class Order(unittest.TestCase):
    def test_manifest_row_order_is_not_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            a = export(Path(td) / "a", ["one.txt", "two.txt"])
            b = export(Path(td) / "b", ["two.txt", "one.txt"])
            self.assertEqual(mod.comparable_export(a), mod.comparable_export(b))

if __name__ == "__main__":
    unittest.main()
