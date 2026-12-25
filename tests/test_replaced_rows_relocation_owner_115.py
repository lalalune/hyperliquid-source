"""A relocation mask must belong to the row's own window, whatever the container.

``ReplacedRows.compare`` rejected a relocation record of another window only
for ``["records", i, "relocations"]`` pointers.  Rows whose pointer is
``["windows", i, "relocations"]`` (the data-equal-functions shard form) were
compared under another window's mask unchecked, so an index shift in the
evidence file could mask exactly the bytes that differ and still qualify.
"""
import hashlib
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import replaced_rows
from replaced_rows import ReplacedRows

START, SIZE = 0x1000, 16
NODE = bytes(range(64))
BODY = NODE[:SIZE]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RelocationOwner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        node = root / replaced_rows.NODE
        node.parent.mkdir(parents=True)
        node.write_bytes(NODE)

        byte_progress = types.ModuleType("byte_progress")
        byte_progress.compare = lambda body, target, fields: {"relocation_qualified": True}
        elf_index = types.ModuleType("elf_index")
        elf_index.sections = lambda image: [
            {"name": ".text", "address": START, "offset": 0, "size": len(image)}]
        for name, module in (("byte_progress", byte_progress), ("elf_index", elf_index)):
            previous = sys.modules.get(name)
            sys.modules[name] = module
            self.addCleanup(
                lambda name=name, previous=previous: sys.modules.__setitem__(name, previous)
                if previous is not None else sys.modules.pop(name, None))
        previous_sha = replaced_rows.SHA256
        replaced_rows.SHA256 = sha(NODE)
        self.addCleanup(setattr, replaced_rows, "SHA256", previous_sha)

        self.rows = ReplacedRows(root, {"evidence_sha256": {}})
        self.rows.evidence = lambda path: BODY
        self.owner = {"start": START, "end": START + SIZE, "relocations": []}
        self.rows.record = lambda ref: (
            self.owner if len(ref["pointer"]) == 2 else self.owner["relocations"])

    def row(self, container):
        return {
            "id": "row", "start": START, "end": START + SIZE,
            "target_body_sha256": sha(BODY),
            "source": {"path": "bodies.bin", "encoding": "binary", "offset": 0,
                       "length": SIZE, "body_sha256": sha(BODY)},
            "relocations": {"path": "evidence.json",
                            "pointer": [container, 0, "relocations"]},
        }

    def test_own_window_mask_passes_for_each_container(self):
        for container in ("records", "windows"):
            with self.subTest(container=container):
                self.assertTrue(self.rows.compare(self.row(container))["relocation_qualified"])

    def test_another_windows_mask_is_rejected_for_each_container(self):
        # The neighbouring window's record, as an index shift would select.
        self.owner = {"start": START + SIZE, "end": START + 2 * SIZE, "relocations": []}
        for container in ("records", "windows", "functions"):
            with self.subTest(container=container):
                with self.assertRaisesRegex(AssertionError, "relocation record of another window"):
                    self.rows.compare(self.row(container))


if __name__ == "__main__":
    unittest.main()
