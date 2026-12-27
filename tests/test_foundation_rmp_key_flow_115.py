"""RE-001 #3906. Distinguish harmless key allocation changes from a broken copy."""
import hashlib
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3906-foundation-rmp-key-flow"
probe = runpy.run_path(str(HERE / "replay.py"))


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class MessagePackKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["unwind"].load_target()
        cls.rows = json.loads((HERE / "objects.json").read_text())

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_full_comparison(self):
        result = probe["replay"](self.image, self.rows)
        self.assertEqual(result, json.loads((HERE / "differences.json").read_text()))
        self.assertEqual([len(v["differing_offsets"]) for v in result.values()], [21, 19])

    def test_spill_alias(self):
        for va, _, _, _, entry, *_ in probe["READERS"]:
            body = bytearray.fromhex(self.rows[hex(va)]["code"])
            # Read byte 1 from its correct slot twice, losing byte 0.
            body[0xb0] = body[0xb8]
            for grow in (True, False):
                with self.assertRaisesRegex(ValueError, "key byte origins"):
                    probe["trace"](probe["decode"](bytes(body)), entry, grow)

    def test_register_copy(self):
        body = bytearray.fromhex(self.rows["0x5970900"]["code"])
        body[0xf4] = 0x54  # Store dl instead of bl for key byte 8.
        with self.assertRaisesRegex(ValueError, "key byte origins"):
            probe["trace"](probe["decode"](bytes(body)), 0x192, True)

    def test_wrong_stride(self):
        body = bytearray.fromhex(self.rows["0x5973d20"]["code"])
        body[0xab] = 55
        with self.assertRaisesRegex(ValueError, "row stride"):
            probe["trace"](probe["decode"](bytes(body)), 0x1a4, False)

    def test_misdirected_field(self):
        rows = deepcopy(self.rows)
        rows["0x5970900"]["fields"][2]["offset"] += 1
        with self.assertRaisesRegex(ValueError, "relocation coverage"):
            probe["replay"](self.image, rows)

    def test_wrong_literal_or_exception_table(self):
        rows = deepcopy(self.rows)
        rows["0x5973d20"]["fields"][2]["text"] = "user"
        with self.assertRaisesRegex(ValueError, "literal"):
            probe["replay"](self.image, rows)
        rows["0x5973d20"]["unwind"]["lsda"] = ""
        with self.assertRaisesRegex(ValueError, "unwind record"):
            probe["replay"](self.image, rows)

    def test_manifest(self):
        entries = manifest_entries((HERE / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(HERE).as_posix() for p in HERE.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)
