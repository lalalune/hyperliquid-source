import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_sstore_gas115 as t  # noqa: E402


class SstoreGas115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
        cls.cases = t.all_cases()

    def detected(self, mut=frozenset(), override=None):
        # scan the full case list until the first mismatch, so rare paths are not sampled away
        _, bad, _ = t.evaluate(self.image, override=override, mut=mut, stop_on_first=True, cases=self.cases)
        return bad > 0

    def test_wrong_digest_rejected(self):
        data = bytearray(t.BINARY.read_bytes())
        data[self.image.text["offset"] + 1] ^= 0x40
        with self.assertRaises(t.ToolError):
            t.Image(bytes(data))

    def test_code_outside_text_rejected(self):
        end = self.image.text["address"] + self.image.text["size"]
        with self.assertRaises(t.ToolError):
            self.image.code(end + 0x10, 4)
        with self.assertRaises(t.ToolError):
            self.image.code(end - 2, 4)

    def test_static_constants(self):
        consts, decoded = t.static_evidence(self.image)
        self.assertEqual(sorted(consts["handler_direct_calls"]["0x2994990"].values()),
                         ["0x2977910", "0x2977910", "0x299f680", "0x299f910"])
        self.assertEqual(sorted(consts["handler_direct_calls"]["0x2994490"].values()),
                         ["0x2977cd0", "0x2977cd0", "0x299f680", "0x299f910"])
        self.assertEqual(len(consts["twin_operands"]), 6)
        self.assertEqual(consts["functions"]["0x2994990"]["instructions"], 288)
        self.assertEqual(consts["functions"]["0x2994490"]["instructions"], 288)
        self.assertEqual(consts["functions"]["0x299f910"]["instructions"], 105)
        self.assertEqual(consts["functions"]["0x299f680"]["instructions"], 187)
        self.assertEqual(sorted(decoded), sorted(t.FUNCS))

    def test_reconstruction_examples(self):
        p = {off: 0 for off in t.PARAM_OFFS}
        p.update({0xa0: 20000, 0xa8: 2900, 0xb0: 4800, 0xd0: 2100, 0x138: 19900, 0x140: 2800})
        self.assertEqual(t.sstore_cost(p, 1, 0, 0, 5, 1), 2100 + 20000)
        self.assertEqual(t.sstore_cost(p, 1, 7, 7, 5, 0), 2900)
        self.assertEqual(t.sstore_cost(p, 1, 7, 6, 5, 0), 0)
        self.assertEqual(t.sstore_cost(p, 0, 9, 0, 5, 1), 20000)
        self.assertEqual(t.sstore_refund(p, 1, 7, 7, 0), 4800)
        self.assertEqual(t.sstore_refund(p, 1, 7, 0, 7), -4800 + 2800)
        self.assertEqual(t.sstore_refund(p, 1, 0, 3, 0), 19900)
        self.assertEqual(t.sstore_refund(p, 0, 7, 3, 0), 4800)

    def test_sample_matches(self):
        _, bad, _ = t.evaluate(self.image, cases=self.cases[::9])
        self.assertEqual(bad, 0)

    def test_outcome_families_present(self):
        rows, bad, _ = t.evaluate(self.image, cases=self.cases[:800])
        self.assertEqual(bad, 0)
        seen = {t.outcome(c, got).split("/")[0] for _, c, _, got, _ in rows}
        for want in ("ok", "out-of-gas", "sentry", "static", "underflow", "store-error", "panic"):
            self.assertIn(want, seen)

    def test_rejects_changed_check_byte(self):
        data = bytearray(self.image.data)
        sec = self.image.text
        data[0x2994aab - sec["address"] + sec["offset"]] = 0x37
        with self.assertRaises(t.ToolError):
            t.static_evidence(t.Image(bytes(data), check=False))

    def test_model_mutants_detected(self):
        for name in t.MODEL_MUTANTS:
            with self.subTest(name=name):
                self.assertTrue(self.detected(mut=frozenset([name])))

    def test_code_mutants_detected(self):
        for va, byte, _ in t.BYTE_MUTANTS:
            with self.subTest(va=hex(va)):
                self.assertNotEqual(self.image.code(va, 1)[0], byte)
                self.assertTrue(self.detected(override={va: byte}))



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
        _buf = bytearray(4)
        t.put(_buf, 0, 2, 0x1234)
        self.assertEqual(bytes(_buf), b'\x34\x12\x00\x00')
        self.assertEqual(t.u(b'\x34\x12', 0, 2), 0x1234)
        self.assertEqual(t.s64(5), 5)
        self.assertEqual(t.s64((1 << 64) - 1), -1)
        self.assertEqual(t.sat_add_i64(1, 2), 3)
        self.assertEqual(t.sat_sub_i64(5, 2), 3)
        self.assertEqual(t.wtag(0), '0')
        self.assertEqual(t.wtag(5), '0x5')
        for fn, args in ((t.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (t.put, (bytearray(4), 0, 2, Va(1))),
                         (t.u, (Blob(b'\x34\x12'), 0, 2)),
                         (t.u, (b'\x34\x12', True, 2)),
                         (t.s64, (True,)),
                         (t.s64, (Va(5),)),
                         (t.sat_add_i64, (True, 2)),
                         (t.sat_add_i64, (1, Va(2))),
                         (t.sat_sub_i64, (True, 2)),
                         (t.sat_sub_i64, (5, Va(2))),
                         (t.wtag, (True,)),
                         (t.wtag, (Va(5),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_exact_cost_refund_helpers(self):
        class Va(int):
            pass
        class Map(dict):
            pass
        class Mut(frozenset):
            pass
        p = {0xa0: 20000, 0xa8: 5000, 0xb0: 4800, 0xd0: 2100, 0x138: 19900, 0x140: 2800}
        self.assertEqual(t.sstore_cost(p, 0, 0, 0, 1, 0), 20000)
        self.assertEqual(t.sstore_cost(p, 1, 0, 0, 1, 1), 22100)
        self.assertEqual(t.sstore_refund(p, 0, 0, 1, 0), 4800)
        self.assertEqual(t.sstore_refund(p, 1, 1, 1, 0), 4800)
        self.assertEqual(len(t.result_bytes({"result": (1, 2, 3, 0), "pad": bytes(7)})), 104)
        p_bool = dict(p)
        p_bool[0xa0] = True
        for fn, args in ((t.sstore_cost, (Map(p), 0, 0, 0, 1, 0)),
                         (t.sstore_cost, (p_bool, 0, 0, 0, 1, 0)),
                         (t.sstore_cost, (p, True, 0, 0, 1, True)),
                         (t.sstore_cost, (p, 1, Va(0), 0, 1, 0)),
                         (lambda: t.sstore_cost(p, 1, 0, 0, 1, 0, Mut()), ()),
                         (t.sstore_refund, (p, 0, 0, True, 0)),
                         (t.sstore_refund, (p, Va(1), 1, 1, 0)),
                         (t.result_bytes, ({"result": [1, 2, 3, 0], "pad": bytes(7)},)),
                         (t.result_bytes, ({"result": (1, 2, 3, True), "pad": bytes(7)},)),
                         (t.result_bytes, (Map(result=(1, 2, 3, 0), pad=bytes(7)),))):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_sstore_gas115", _Path(__file__).resolve().parents[1] / "tools" / "re11_sstore_gas115.py")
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
        img = t.Image.__new__(t.Image)
        img.data = b"12345678"
        img.secs = [{"name": ".text", "type": 1, "address": 0x1000,
                     "size": 8, "offset": 0}]
        img.mapped = [(0x1000, 0, 8, ".text")]
        img.relative, img.imports = {}, {}
        img.text = img.secs[0]
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().read(0x1000, 8), b"12345678")
        self.assertEqual(self._image().section_of(0x1000), (".text", 0))
        self.assertEqual(self._image().code(0x1000, 8), b"12345678")
        for field, call in (("data", lambda i: i.read(0x1000, 8)),
                            ("mapped", lambda i: i.section_of(0x1000)),
                            ("relative", lambda i: i.word(0x1000)),
                            ("text", lambda i: i.code(0x1000, 8)),
                            ("imports", lambda i: i.import_name(0x1000)),
                            ("secs", lambda i: i.import_name(0x1000))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == "__main__":
    unittest.main()
