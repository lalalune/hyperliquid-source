"""Static controls for the staged and direct node #115 MessagePack readers."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-foundation-map-visitors"
probe = runpy.run_path(str(PACKET / "replay.py"))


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


class Visitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((PACKET / "records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_only_exact_functions_registered(self):
        code, report, lines = self.compare()
        self.assertEqual(code, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((PACKET / "differences.json").read_bytes()))
        self.assertEqual(lines, (PACKET / "results.tsv").read_text())
        starts = [0x5970900, 0x5973D20, 0x59835F0]
        self.assertEqual([int(s.split()[0], 16) for s in lines.splitlines()[1:]], starts)
        shard = ROOT / "research/byte-windows/foundation-map-visitors-5970900.json"
        items = json.loads(shard.read_bytes())["windows"]
        self.assertEqual([item["start"] for item in items], starts)
        end = 0
        for item, size in zip(items, (1268, 1349, 1369), strict=True):
            src = item["source"]
            self.assertEqual((src["offset"], src["length"]), (end, size))
            self.assertEqual(item["end"], item["start"] + size)
            self.assertEqual(ROOT/src["path"], PACKET/"placed.bin")
            part = code[end:end+size]
            self.assertEqual(part, self.image.body(item["start"], size))
            self.assertEqual(sha256(part).hexdigest(), item["target_body_sha256"])
            self.assertEqual(src["body_sha256"], item["target_body_sha256"])
            end += size
        self.assertEqual(end, len(code))

    def test_vault_key_spill_pairs(self):
        # Key result starts at rsp+0x49. Store bytes 4 and 6 in separate
        # stack slots, then reload them to the same positions of a 72-byte row.
        row = self.doc["staged"][0]
        target = self.image.body(0x596C600, 1269)
        for code, slots in ((bytes.fromhex(row["body"]), (22, 21)), (target, (21, 22))):
            for pos, store, load, slot in ((4, 0x1D8, 0xC7, slots[0]), (6, 0x1C6, 0xD9, slots[1])):
                self.assertEqual(code[store-5:store+4], bytes.fromhex("0fb64424") +
                                 bytes([0x49+pos]) + bytes.fromhex("884424") + bytes([slot]))
                self.assertEqual(code[load:load+9], bytes.fromhex("0fb65424") +
                                 bytes([slot]) + bytes.fromhex("8854c8") + bytes([pos]))

    def test_field_corruption(self):
        for name, idx, value in (("relocations", 4, [0x22F, 9]), ("addends", 6, 0),
                                 ("names", 5, "grow_one"), ("literals", 0, "User")):
            with self.subTest(name=name):
                self.doc = deepcopy(self.saved)
                self.doc["staged"][1][name][idx] = value
                with self.assertRaises(ValueError):
                    self.compare()

    def test_full_bytes_and_extent(self):
        for index, off in ((0, 0x1DB), (1, 0), (2, 0x242), (3, -1)):
            with self.subTest(index=index):
                self.doc = deepcopy(self.saved)
                row = self.doc["staged"][index]
                code = bytearray.fromhex(row["body"])
                code[off] ^= 1
                row["body"] = code.hex()
                with self.assertRaises(ValueError):
                    self.compare()
        self.doc = deepcopy(self.saved)
        self.doc["staged"][1]["body"] = self.doc["staged"][1]["body"][:-2]
        with self.assertRaisesRegex(ValueError, "extent"):
            self.compare()

    def test_unwind_with_recomputed_digest(self):
        row = self.doc["staged"][3]
        row["frame"]["lsda"] = self.doc["direct"][3]["frame"]["lsda"]
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "unwind"):
            self.compare()

    def test_direct_control_must_remain_distinct(self):
        self.doc["direct"][2] = self.doc["staged"][2]
        with self.assertRaisesRegex(ValueError, "direct control"):
            self.compare()

    def test_target_and_order(self):
        self.doc["target_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.compare()
        self.doc = deepcopy(self.saved)
        self.doc["staged"].reverse()
        with self.assertRaisesRegex(ValueError, "visitor"):
            self.compare()


class Evidence(unittest.TestCase):
    def test_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
