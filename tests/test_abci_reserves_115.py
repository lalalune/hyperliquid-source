"""Static controls for the RE-009 #3923 BolePool.r writers."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-reserves"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import compiler_shard  # noqa: E402
from byte_progress import compare
from elf_index import sections


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BolePoolReserves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if sha(cls.image) != cls.doc["target_sha256"]:
            raise ValueError("node digest")
        cls.sections = [s for s in sections(cls.image) if s["flags"] & 2]
        cls.src = (PACKET / "bodies.bin").read_bytes()
        cls.rows = cls.doc["records"]

    def test_symbol_disambiguator_must_change_consistently(self):
        spec = importlib.util.spec_from_file_location("reserves_replay", PACKET / "replay.py")
        replay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(replay)
        original = (PACKET / "census.json").read_bytes()
        old = b"Cs2VRNxYhrUzj_10serde_core3ser"
        new = b"CsjgepZkwcsTl_10serde_core3ser"
        self.assertEqual(original.count(old), 4)
        expected = replay.stable(original)
        self.assertEqual(replay.stable(original.replace(old, new)), expected)
        for changed in (original.replace(old, new, 1),
                        original.replace(b"serde_core", b"serde_fake"),
                        original.replace(b"collect_seq", b"collect_map"),
                        original.replace(b"14FallibleWriter", b"14DifferentWrite")):
            self.assertNotEqual(replay.stable(changed), expected)

    def read(self, addr, size):
        sec, = [s for s in self.sections if 0 <= addr - s["address"] <= s["size"] - size]
        pos = sec["offset"] + addr - sec["address"]
        return self.image[pos:pos + size]

    def test_windows_and_unwind(self):
        shard = compiler_shard(ROOT / "research/byte-windows/abci-reserves.json", PACKET.name)
        self.assertEqual([w["start"] for w in shard["windows"]], [0x2bbec80, 0x5a0a380])
        self.assertEqual(len(self.src), 797)
        for i, (w, row) in enumerate(zip(shard["windows"], self.rows, strict=True)):
            native = self.read(w["start"], 797)
            self.assertEqual(sha(native), row["target_body_sha256"])
            self.assertEqual(sha(self.src), w["source"]["body_sha256"])
            self.assertEqual(row["source_offset"], w["source"]["offset"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(compare(self.src, native, row["relocations"]), row["comparison"])
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 741)
            for field in ("range", "cfa", "cie", "personality", "lsda"):
                self.assertEqual(row["source_frame"][field], row["target_frame"][field])

    def test_named_keys_and_nested_reserve_writers(self):
        for row in self.rows:
            start = row["start"]
            placed = bytearray(self.src)
            keys = b""
            for r, link in zip(row["relocations"], row["bindings"], strict=True):
                dest = int(link["destination"], 16)
                struct.pack_into("<i", placed, r["offset"], dest - start - r["offset"] - 4)
                if "literal" in link:
                    self.assertEqual(r["kind"], 2)
                    keys += self.read(dest, 1)
                else:
                    self.assertEqual(r["kind"], 4)
            self.assertEqual(placed, self.read(start, 797))
            self.assertEqual(keys, b"upt")
            self.assertNotEqual(keys.decode(), self.doc["controls"]["keys"]["rejected_keys"])
            self.assertEqual(sha(self.src), self.doc["controls"]["keys"]["sha256"])
            seq, = [r["archive"] for r in row["helpers"].values() if r["role"] == "collect_seq"]
            self.assertEqual(sorted(r["bytes"] for r in seq["values"].values()), [934, 1473])
            for dest, r in seq["values"].items():
                self.assertEqual(sha(self.read(int(dest, 16), r["bytes"])), r["target_sha256"])
            self.assertEqual(self.read(int(row["parent"]["key_address"],16), 1), b"r")

    def test_binding_and_length_controls(self):
        first, second = self.rows
        addr = first["start"]
        raw = bytearray(self.read(addr, 797))
        field = first["relocations"][2]
        other = int(second["bindings"][5]["destination"], 16)
        struct.pack_into("<i", raw, field["offset"], other - addr - field["offset"] - 4)
        self.assertTrue(compare(self.src, raw, first["relocations"])["relocation_qualified"])
        self.assertNotEqual(raw, self.read(addr, 797))
        self.assertEqual(self.read(other,1), b"p")
        raw[33] ^= 1
        self.assertFalse(compare(self.src, raw, first["relocations"])["relocation_qualified"])
        with self.assertRaises(ValueError):
            compare(self.src, raw[:-1], first["relocations"])
        sizes = [self.doc["controls"][k]["length"] for k in ("bool", "transparent", "unmodified")]
        self.assertEqual(sizes, [791, 800, 753])
