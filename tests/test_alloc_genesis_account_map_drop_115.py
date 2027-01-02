"""Recheck the node 115 genesis account map drop window 0x5bd3290 against the captured bytes."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

HERE = ROOT / "research/work-items/RE-001-node115-alloc-genesis-account-map-drop"
ELF = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLEES = {0x5BD1B30, 0x5BD2AB0, 0x5BD16E0}


class GenesisAccountMapDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ELF.read_bytes()
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.body = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        # The row as this packet registered it; a dependency wave may have filled its relocation fields since.
        cls.reg = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in reg["windows"]}
        cls.pinned = reg["evidence_sha256"]

    def rd(self, va, n):
        phoff, = struct.unpack_from("<Q", self.data, 0x20)
        count, = struct.unpack_from("<H", self.data, 0x38)
        for i in range(count):
            kind, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", self.data, phoff + 56 * i)
            if kind == 1 and vaddr <= va < vaddr + filesz:
                return self.data[off + va - vaddr: off + va - vaddr + n]
        raise KeyError(hex(va))

    def test_pins(self):
        self.assertEqual(sha256(self.data).hexdigest(), TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        for name in ("windows.json", "bodies.bin"):
            self.assertEqual(self.pinned[str(HERE.relative_to(ROOT) / name)], sha256((HERE / name).read_bytes()).hexdigest())

    def test_recompare_and_negative_control(self):
        (r,) = self.doc["records"]
        w = self.reg[r["id"]]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (0x5BD3290, 0x5BD33A6, "foundation", "rust-alloc"))
        self.assertEqual(sha256(self.body).hexdigest(), w["source"]["body_sha256"])
        target = self.rd(r["start"], r["end"] - r["start"])
        self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
        res = compare(self.body, target, r["relocations"])
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
        masks = {x["offset"] + k for x in r["relocations"] for k in range(x["width"])}
        probe = next(o for o in range(len(target)) if o not in masks)
        bad = bytearray(target)
        bad[probe] ^= 0xFF
        self.assertFalse(compare(self.body, bytes(bad), r["relocations"])["relocation_qualified"])

    def test_callee_binding(self):
        (r,) = self.doc["records"]
        seen = {}
        for d in r["relocation_destinations"]:
            self.assertEqual(seen.setdefault(d["symbol"], d["va"]), d["va"], d["symbol"])
        direct = {int(d["va"], 16) for d in r["relocation_destinations"] if d["kind"] == 4 and d["symbol"] != "_Unwind_Resume"}
        self.assertEqual(direct, CALLEES)
        for va in CALLEES:
            self.assertTrue(any(w["target"] == "node115" and w["start"] == va for w in self.reg.values()), hex(va))


if __name__ == "__main__":
    unittest.main()
