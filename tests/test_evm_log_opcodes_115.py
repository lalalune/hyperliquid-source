"""Tests for tools/evm_log_opcodes_115.py model entry points (node #115 LOG0..LOG4).

The pure-Python reconstruction entry points take native u64/u256 words, a
LOG0..LOG4 topic count and a known handler family.  Out-of-domain spellings
must be refused with ValueError instead of computing a garbage charge,
mutating state, or crashing with a raw TypeError/KeyError.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_log_opcodes_115 as t  # noqa: E402


def state(**over):
    s = {"c50": 3, "c58": 512, "c30": 8, "c38": 375, "mem_words": 0, "mem_cost": 0,
         "gas": 1 << 60, "base": 0, "flag": 0, "cell_len": 0, "cell_cap": 1 << 16,
         "membuf": bytearray(1 << 16), "events": [], "static": 0,
         "stack": [1, 0], "alloc_mem": bytearray(1 << 15), "bump": 0,
         "alloc_count": 0, "alloc_fail": 0, "odd": 0, "vt_odd": 11, "vt_even": 22,
         "addr": bytes(20), "log_len": 0, "log_cap": 0, "records": [],
         "drop_name": {t.EMPTY_VT["AB"]: "drop_static", t.EMPTY_VT["C"]: "drop_static_c",
                       11: "drop_odd", 22: "drop_even"}}
    s.update(over)
    return s


class ModelDomainTests(unittest.TestCase):
    def test_mem_cost_refuses_out_of_domain(self):
        for args in [(-1, 3, 512), (2.5, 3, 512), (True, 3, 512), (1 << 64, 3, 512),
                     (4, -1, 512), (4, 3, -512), (4, 1.5, 512)]:
            with self.assertRaises(ValueError):
                t.mem_cost(*args)

    def test_resize_model_refuses_out_of_domain_words(self):
        for words in (-1, 1.5, True, 1 << 64):
            with self.assertRaises(ValueError):
                t.resize_model(state(), words)

    def test_u256_limbs_refuses_out_of_domain(self):
        for w in (-1, 1 << 256, 1.5, True):
            with self.assertRaises(ValueError):
                t.u256_limbs(w)

    def test_log_model_refuses_out_of_domain(self):
        for n, fam, stack in [(-1, "AB", [0, 0]), (5, "AB", [9, 8, 7, 6, 5, 1, 0]),
                              (2.0, "AB", [7, 6, 1, 0]), (True, "AB", [7, 1, 0]),
                              (0, "X", [1, 0]), (0, 1, [1, 0])]:
            with self.assertRaises(ValueError):
                t.log_model(n, fam, state(stack=list(stack)))

    def test_alloc_model_refuses_out_of_domain_size(self):
        for size in (-16, 1.5, True):
            with self.assertRaises(ValueError):
                t.alloc_model(state(), size)

    def test_in_domain_behaviour_unchanged(self):
        self.assertEqual(t.mem_cost(4, 3, 512), 12)
        self.assertIsNone(t.mem_cost(0, 3, 0))
        self.assertEqual(t.u256_limbs((1 << 64) + 5), [5, 1, 0, 0])
        self.assertEqual(t.resize_model(state(), 2), 0)
        self.assertEqual(t.log_model(0, "AB", state()), 0)
        self.assertEqual(t.log_model(2, "C", state(stack=[7, 6, 1, 0])), 0)
        self.assertEqual(t.alloc_model(state(), 32), t.ALLOC)



class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = t.Image.__new__(t.Image)
        img.data = bytes(0x100)
        img.secs = [{"name": ".dynsym", "offset": 0},
                    {"name": ".dynstr", "offset": 0x40}]
        img.mapped = [(0x1000, 0, 0x100, ".text")]
        img.relative, img.imports = {}, {0x2000: 0}
        img.text = {"address": 0x1000, "offset": 0, "size": 0x100}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().section_of(0x1000), (".text", 0))
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().word(0x1000), 0)
        self.assertEqual(self._image().code(0x1000, 4), bytes(4))
        for field, call in (("mapped", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("mapped", lambda i: i.read(0x1000, 4)),
                            ("relative", lambda i: i.word(0x1000)),
                            ("text", lambda i: i.code(0x1000, 4)),
                            ("data", lambda i: i.code(0x1000, 4)),
                            ("secs", lambda i: i.import_name(0x2000)),
                            ("imports", lambda i: i.import_name(0x2000)),
                            ("data", lambda i: i.import_name(0x2000))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class Surrogate1215Test(unittest.TestCase):
    def test_refuses_malformed_input_1215(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate(t.pathlib.Path('\ud800'))
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('')
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('\ud800')
        with self.assertRaisesRegex(t.ToolError, "main"):
            t.main(['\ud800'])
        with self.assertRaisesRegex(t.ToolError, "main"):
            t.main(['--out', '\ud800'])
        with self.assertRaisesRegex(t.ToolError, "main"):
            t.main(['--out', ''])
        with self.assertRaisesRegex(t.ToolError, "main"):
            t.main('--out')
        with self.assertRaises(SystemExit) as _help:
            t.main(['--help'])
        self.assertEqual(_help.exception.code, 0)

class FieldAccessorTests(unittest.TestCase):
    """put/u are the native-width field accessors for the host/cell/
    context layouts: an overrunning store must not grow the buffer,
    a short load must not return a truncated word, and loose
    spellings must refuse instead of wrapping or crashing raw."""

    def test_put_refuses_out_of_domain(self):
        for buf, off, size, value in [
                (bytearray(8), 6, 8, 1),      # overrun grew the buffer
                (bytearray(8), 8, 8, 1),      # past-the-end append
                (bytearray(8), -8, 8, 1),     # negative offset wrapped
                (bytearray(8), 0, True, 1),   # bool size
                (bytearray(8), 0, 8, True),   # bool value
                (bytearray(8), 0.0, 8, 1),    # float offset
                (bytearray(8), 0, 3, 1),      # non-native width
                (bytes(8), 0, 8, 1)]:         # immutable buffer
            with self.assertRaises(ValueError, msg=repr((off, size, value))):
                t.put(buf, off, size, value)
            self.assertEqual(len(buf), 8)

    def test_u_refuses_out_of_domain(self):
        for buf, off, size in [(b"\x01", 0, 8),        # truncated word
                               (bytes(8), 4, 8),        # short tail read
                               (bytes(8), -8, 8),       # negative offset
                               (bytes(8), 0, True),     # bool size
                               (bytes(8), 0, 3),        # non-native width
                               ("12345678", 0, 8)]:     # str buffer
            with self.assertRaises(ValueError, msg=repr((off, size))):
                t.u(buf, off, size)

    def test_in_domain_behaviour_unchanged(self):
        buf = bytearray(16)
        t.put(buf, 8, 8, (1 << 64) + 5)   # value wraps at qword width
        self.assertEqual(t.u(buf, 8, 8), 5)
        t.put(buf, 0, 4, -1)
        self.assertEqual(t.u(bytes(buf), 0, 4), 0xFFFFFFFF)
        self.assertEqual(len(buf), 16)

def _pinned_constants_refused_1115():
    # M64/M256 rebound changed memory-gas saturation and limb splitting,
    # HANDLERS/TABLES rebound dispatched other LOG bodies,
    # resize/grow/reserve and message witnesses rebound attested other
    # sites, LOG_SIZES/REC/status words rebound spelled substituted
    # sizes and results, SHA256 rebound moved the identity gate; any
    # name deleted crashed raw. The names could be rebound or deleted
    # unchecked.
    import evm_log_opcodes_115 as mod
    names = ('SHA256', 'M32', 'M64', 'M128', 'M256', 'TABLES', 'HANDLERS',
             'RESIZE', 'LOG_GROW', 'RESERVE', 'EMPTY_VT', 'MSG',
             'RESIZE_MSG', 'LOG_SIZES', 'REC', 'RET_STATIC',
             'RET_UNDERFLOW', 'RET_BIG', 'RET_GAS', 'RET_MEMGAS',
             'WORD_BOUNDS', 'MODES')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.mem_cost(2, 3, 512)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.HANDLERS = {}
        try:
            refused()
        finally:
            mod.HANDLERS = saved['HANDLERS']
        del mod.M64
        try:
            refused()
        finally:
            mod.M64 = saved['M64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.mem_cost(2, 3, 512) == 6
    assert mod.mem_cost(1, 0, 0) is None
    assert mod.u256_limbs(1 + (2 << 64)) == [1, 2, 0, 0]
    assert mod.LOG_SIZES['AB'][4] == 1337
    assert mod.RET_STATIC == 0x28
    assert mod.HANDLERS['AB'][0] == 0x4330700
    assert mod.REC == 0x50


class PinnedConstantsRefused1115(unittest.TestCase):
    def test_pinned_constants_refused_1115(self):
        _pinned_constants_refused_1115()

if __name__ == "__main__":
    unittest.main()
