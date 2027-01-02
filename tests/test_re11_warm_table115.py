import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_warm_table115 as T  # noqa: E402

FOLDER = ROOT / "research" / "work-items" / "RE-011-warm-table-growth-115"


class WarmTableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = T.Image(T.BINARY.read_bytes())
        T.init_globals(cls.image)
        cls.cases = T.all_cases()
        cls.sample = cls.cases[::9]

    def test_rejects_wrong_binary(self):
        data = bytearray(self.image.data)
        data[0x1000] ^= 1
        with self.assertRaises(T.ToolError):
            T.Image(bytes(data))

    def test_static_evidence(self):
        st = T.static_evidence(self.image)
        self.assertEqual(st["special_const"]["hex"], "80" * 16)
        self.assertEqual([f["start"] for f in st["functions"]], ["0x3eda870", "0x3ed8040", "0x143d5f0", "0x2a03a10"])
        self.assertEqual(st["got"]["memmove"]["import"], "memmove")
        with self.assertRaises(T.ToolError):
            T.fde_rows(self.image, {T.MAP_RESERVE + 1})

    def test_sample_matches_model(self):
        res = T.evaluate(self.image, self.sample)
        self.assertEqual([r[0]["kind"] for r in res if not r[3]], [])
        kinds = {T.outcome(c, g) for c, _, g, _ in res}
        for k in ("rehash_in_place", "resize_free_old", "resize_from_static", "alloc_err", "alloc_error",
                  "capacity_overflow", "capacity_overflow_err", "drop_inner_and_outer"):
            self.assertIn(k, kinds)

    def test_model_mutants_detected(self):
        m = T.Machine(self.image)
        for mut in T.MODEL_MUTANTS:
            # first case (full list) where the wrong reconstruction predicts something else; the real code must disagree with it
            c = next((c for c in self.cases if T.model_case(c, frozenset([mut])) != T.model_case(c)), None)
            self.assertIsNotNone(c, mut)
            self.assertNotEqual(T.model_case(c, frozenset([mut])), T.run_case(m, c), mut)

    def test_code_byte_mutants_detected(self):
        for at, imm_at, old, new, what in T.byte_mutants(self.image):
            kind = "drop" if 0x2000000 < at < 0x3000000 else ("set" if at < 0x2000000 else "map")
            rel = [c for c in self.cases if c["kind"] == kind]
            res = T.evaluate(self.image, rel, override={imm_at: new}, stop_on_first=True)
            self.assertTrue(any(not r[3] for r in res), what)

    def test_out_of_range_code_rejected(self):
        with self.assertRaises(T.ToolError):
            self.image.code(self.image.text["address"] + self.image.text["size"] - 2, 16)

    def test_regeneration_matches_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            T.generate(tmp)
            for name in ("cases.tsv", "constants.json", "decoded-instructions.tsv", "negative-controls.tsv",
                         "outcome-classes.tsv", "summary.json"):
                a = (pathlib.Path(tmp) / name).read_bytes()
                b = (FOLDER / name).read_bytes()
                self.assertEqual(hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest(), name)

    def test_manifest(self):
        rows = (FOLDER / "MANIFEST.sha256").read_text().splitlines()
        names = set()
        for row in rows:
            digest, name = row.split("  ", 1)
            names.add(name)
            self.assertEqual(hashlib.sha256((FOLDER / name).read_bytes()).hexdigest(), digest, name)
        on_disk = {p.name for p in sorted(FOLDER.iterdir()) if p.name != "MANIFEST.sha256"}
        self.assertEqual(names, on_disk)



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        class Mut(frozenset):
            pass
        _buf = bytearray(4)
        T.put(_buf, 0, 2, 0x1234)
        self.assertEqual(bytes(_buf), b'\x34\x12\x00\x00')
        self.assertEqual(T.u(b'\x34\x12', 0, 2), 0x1234)
        self.assertEqual(T.fold(1, 1), 1)
        self.assertEqual(T.rol(1, 1), 2)
        self.assertEqual(T.w64(b'\x01' + bytes(7), 0), 1)
        self.assertEqual(T.full_cap(7), 7)
        self.assertEqual(T.full_cap(15), 14)
        self.assertEqual(T.buckets_for(3, 'map'), 4)
        self.assertEqual(T.buckets_for(14, 'set'), 16)
        self.assertEqual(T.layout(4, 8), (32, 52))
        for fn, args in ((T.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (T.put, (bytearray(4), 0, 2, Va(1))),
                         (T.u, (Blob(b'\x34\x12'), 0, 2)),
                         (T.u, (b'\x34\x12', True, 2)),
                         (T.fold, (True, 1)),
                         (T.fold, (1, Va(1))),
                         (T.rol, (True, 1)),
                         (T.rol, (1, Va(1))),
                         (T.w64, (Blob(bytes(8)), 0)),
                         (T.w64, (bytes(8), Va(0))),
                         (T.full_cap, (True,)),
                         (T.full_cap, (Va(7),)),
                         (T.buckets_for, (True, 'map')),
                         (T.buckets_for, (3, Text('map'))),
                         (lambda: T.buckets_for(3, 'map', Mut()), ()),
                         (T.layout, (True, 8)),
                         (T.layout, (4, Va(8)))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class ExactHashInputs(unittest.TestCase):
    def test_exact_operands(self):
        g = (0x1111111111111111, 0x2222222222222222)
        data = bytes(range(32))
        self.assertEqual(T.bytes_hash(data, 1, g), T.bytes_hash(data, 1, g))
        for fn, args in ((T.bytes_hash, (data, True, g)),
                         (T.bytes_hash, (data, 1, list(g))),
                         (T.hash_u256, (data, 1, g, ["prefix_one"])),
                         (T.hash_addr, (bytes(20), True, 0)),
                         (T.hash_addr, (bytes(20), 1, True))):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_warm_table115", _Path(__file__).resolve().parents[1] / "tools" / "re11_warm_table115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = T.Image.__new__(T.Image)
        img.data = bytes(16)
        img.secs = [{"name": ".dynsym", "offset": 0, "size": 24},
                    {"name": ".dynstr", "offset": 0, "size": 8}]
        img.mapped = [(0x1000, 0, 16, ".text")]
        img.relative = {0x1000: 7}
        img.imports = {}
        img.text = {"address": 0x1000, "offset": 0, "size": 16}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().section_of(0x1000), (".text", 0))
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().word(0x1000), 7)
        self.assertEqual(self._image().code(0x1000, 4), bytes(4))
        for field, call in (("secs", lambda i: i.import_name(0x1000)),
                            ("mapped", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("relative", lambda i: i.word(0x1000)),
                            ("text", lambda i: i.code(0x1000, 4))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == "__main__":
    unittest.main()
