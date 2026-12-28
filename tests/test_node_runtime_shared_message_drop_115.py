"""RE-012 #3927. Complete node #115 shared message destructor and negative controls."""
import hashlib
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-shared-message-drop"
spec = spec_from_file_location("shared_row", PACKET / "verify.py")
row = module_from_spec(spec)
spec.loader.exec_module(row)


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


class SharedMessageDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = row.unwind.load_target()
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.obj = cls.record["compiled"]

    def test_complete_drop(self):
        placed, record = row.compare(self.obj, self.image)
        self.assertEqual(record, self.record)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(placed, self.image.body(0x230BC90, 775))
        self.assertEqual(record["raw_comparison"]["equal_non_relocation_bytes"], 703)
        self.assertEqual(record["raw_comparison"]["raw_equal_bytes"], 711)
        self.assertEqual(len(self.obj["fields"]), 18)
        self.assertEqual([row.START+x for x in self.obj["switch"]], [
            0x230BCCE, 0x230BD2A, 0x230BF33, 0x230BCDF,
            0x230BD62, 0x230BD77, 0x230BF33, 0x230BD06,
        ])

    def test_whole_body_and_all_relocations(self):
        body = bytearray.fromhex(self.obj["body"])
        for offset in range(775):
            body[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "RELA|placed body"):
                row.compare(dict(self.obj, body=body.hex()), self.image)
            body[offset] ^= 1
        for broken in (body[:-1], body+b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                row.place(dict(self.obj, body=broken.hex()))
        for i in range(18):
            bad = deepcopy(self.obj)
            bad["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "RELA"):
                row.place(bad)

    def test_switch_and_unwind(self):
        for i in range(8):
            bad = deepcopy(self.obj)
            bad["switch"][i] += 1
            with self.assertRaisesRegex(ValueError, "switch"):
                row.compare(bad, self.image)
        for key in ("sites", "lsda", "cie", "cfa", "personality"):
            bad = deepcopy(self.obj)
            bad["frame"][key] = bad["frame"][key][:-1]
            with self.assertRaisesRegex(ValueError, "unwind"):
                row.compare(bad, self.image)

    def test_got_and_both_caller_paths(self):
        with patch.dict(self.image.slots, {0x64E4F98: self.image.slots[0x64E4FA0]}):
            with self.assertRaisesRegex(ValueError, "GOT"):
                row.context(self.image)
        original = self.image.body
        for site in (0x100, 0x4ef):
            def changed(start, length):
                data = bytearray(original(start, length))
                if start == row.CALLER:
                    data[site+1] ^= 1
                return data

            with patch.object(self.image, "body", changed), self.assertRaisesRegex(ValueError, "caller"):
                row.context(self.image)



class PacketManifest(unittest.TestCase):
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
