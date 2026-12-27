"""Check the #115 address-set reserve failure and its replacement."""
import hashlib
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-address-set-reserve"
SHARD = ROOT / "research/byte-windows/re-001-node115-address-set-rebuilds.json"
spec = importlib.util.spec_from_file_location("address_set_reserve", PACKET / "rebuild.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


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


@unittest.skipUnless(r.v.ELF.is_file(), "requires node #115")
class AddressSetReserve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = r.v.Node()
        cls.objects = r.read(PACKET / "objects.json")

    def test_linked_chain(self):
        body, report = r.compare(self.node, self.objects)
        self.assertEqual(report, r.read(PACKET / "comparison.json"))
        self.assertEqual(body, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(report["changed"], [698, 699, 700])
        self.assertEqual(report["raw_before"], 990)
        self.assertEqual([row["size"] for row in report["linked"]], [993, 142, 233])

    def test_registry_chain(self):
        row, = [w for w in json.loads(SHARD.read_bytes())["windows"] if w["start"] == r.START]
        self.assertEqual((row["component"], row["dependency"]), ("foundation", "rust-alloc"))
        self.assertEqual(row["source"]["body_sha256"], r.v.sha((PACKET / "placed.bin").read_bytes()))
        self.assertEqual((row["source"]["offset"], row["source"]["length"]), (0, 993))
        self.assertIsNone(row["relocations"])
        prior = row["prior_candidate"]
        self.assertEqual(prior["relocations"]["pointer"], ["records", 446, "relocations"])
        self.assertEqual(prior["source"]["body_sha256"], r.read(PACKET / "comparison.json")["prior"])
        original = prior["prior_candidate"]
        self.assertEqual(original["source"]["body_sha256"], r.v.sha(bytes.fromhex(self.objects[0]["body"])))

    def test_changed_code_or_unwind(self):
        for i in range(3):
            for key in ("body", "cfi"):
                with self.subTest(index=i, key=key):
                    objects = copy.deepcopy(self.objects)
                    raw = bytearray.fromhex(objects[i][key])
                    raw[0] ^= 1
                    objects[i][key] = raw.hex()
                    with self.assertRaisesRegex(ValueError, "collector object|body mismatch|unwind"):
                        r.compare(self.node, objects)

    def test_wrong_symbol_and_addend(self):
        for i, offset in ((0, 698), (1, 96)):
            objects = copy.deepcopy(self.objects)
            call, = [f for f in objects[i]["fields"] if f["offset"] == offset]
            for key, bad in (("symbol", "unrelated"), ("addend", -3)):
                with self.subTest(index=i, key=key):
                    old = call[key]
                    call[key] = bad
                    with self.assertRaisesRegex(ValueError, "relocations|growth symbol|direct call"):
                        r.compare(self.node, objects)
                    call[key] = old

    def test_wrong_reserve_copy(self):
        objects = copy.deepcopy(self.objects)
        objects[1]["body"] = objects[1]["body"][:127 * 2]
        with self.assertRaisesRegex(ValueError, "body lengths"):
            r.compare(self.node, objects)



class PacketManifest(unittest.TestCase):
    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
