import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_create_opcodes_115 as tool  # noqa: E402

IMAGE = tool.Image(tool.BINARY.read_bytes())
EXT = tool.extents(IMAGE)
SH = tool.Shell(IMAGE)
tool._SHELL[0] = SH
MACH = tool.Machine(IMAGE)


def real(c, override=None):
    return tool.run_handler(SH, tool.Machine(IMAGE) if override else MACH, c, tool.HANDLERS[c["fam"]][c["kind"]], override)


def base_case(kind="create", fam="AB", **kw):
    c = tool.make_case(0)
    c.update(kind=kind, fam=fam, mode=-1, static=0, spec=14, gas=1 << 40, mem_words=0, mem_cost=0, base=0, cell_len=0,
             cell_cap=tool.MEMSZ, flag=0, odd=0, alloc_fail=0, c200=0, c208=0, c210=0, c218=0, c265=0, c268=14,
             c48=6, c60=2, c68=32000, c70=64, c168=0, c50=3, c58=512, r190=0, r198=0, pend_tag=tool.NO_PENDING,
             pend_b8=0, pend_c0=0, pend_c8=0, membuf=b"")
    n = 4 if kind == "create2" else 3
    c["length"], c["offset"] = 64, 0
    c["stack"] = ([7] if kind == "create2" else []) + [64, 0, 5]
    c.update(kw)
    return c


class StaticEvidence(unittest.TestCase):
    def test_binary_digest(self):
        self.assertEqual(tool.SHA256, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        with self.assertRaises(tool.ToolError):
            tool.Image(IMAGE.data[:-1] + bytes([IMAGE.data[-1] ^ 1]))

    def test_tables_and_extents(self):
        tool.static_checks(IMAGE, EXT)
        for table in tool.TABLES.values():
            self.assertIn(IMAGE.word(table + 8 * 0xf0), {0x4338c10, 0x4f07ae0})
            self.assertIn(IMAGE.word(table + 8 * 0xf5), {0x4339270, 0x4f07460})

    def test_decode_covers_every_byte(self):
        for f in tool.ALL_FUNCS:
            rows = tool.sweep(IMAGE, f, EXT[f])
            self.assertEqual(sum(fm["len"] for _, fm in rows), EXT[f] - f)

    def test_corrupted_extent_is_refused(self):
        saved = tool.SIZES["AB"]["create"]
        tool.SIZES["AB"]["create"] = saved + 1
        try:
            with self.assertRaises(tool.ToolError):
                tool.static_checks(IMAGE, EXT)
        finally:
            tool.SIZES["AB"]["create"] = saved


class Reconstruction(unittest.TestCase):
    def check(self, c, mut=frozenset()):
        got, want = real(c), tool.model_handler(c, SH, mut)
        return got, want, tool.diff(got, want)

    def test_cases_match_machine_code(self):
        for k in range(0, 4000, 11):
            c = tool.make_case(k)
            got, want, d = self.check(c)
            self.assertEqual(d, [], f"case {k}")

    def test_resize_cases_match_machine_code(self):
        for k in range(0, 600, 13):
            c = tool.make_resize_case(k)
            got = tool.run_resize(SH, MACH, c)
            self.assertEqual(tool.diff(got, tool.model_resize(c, SH, c["words"])), [], f"case {k}")

    def test_status_bytes(self):
        for kind in ("create", "create2"):
            for fam in ("AB", "C"):
                ok = self.check(base_case(kind, fam))
                self.assertEqual(ok[0]["status"], 4)
                self.assertEqual(ok[2], [])
                self.assertEqual(self.check(base_case(kind, fam, static=1))[0]["status"], 0x28)
                self.assertEqual(self.check(base_case(kind, fam, stack=[1, 2]))[0]["status"], 0x2c)
                self.assertEqual(self.check(base_case(kind, fam, stack=([1] if kind == "create2" else []) + [1 << 64, 0, 5]))[0]["status"], 0x24)
                self.assertEqual(self.check(base_case(kind, fam, gas=0))[0]["status"], 0x20)
        self.assertEqual(self.check(base_case("create2", "AB", spec=4))[0]["status"], 0x2b)
        self.assertEqual(self.check(base_case("create", "AB", spec=4))[0]["status"], 4)

    def test_initcode_limit(self):
        c = base_case("create", "C", spec=14, stack=[0xc000 + 0x4000 + 1, 0, 5], length=0x10001)
        self.assertEqual(self.check(c)[0]["status"], 0x35)
        c = base_case("create", "C", spec=13, c268=13, stack=[0xc000 + 1, 0, 5], length=0xc001)
        self.assertEqual(self.check(c)[0]["status"], 0x35)
        c = base_case("create", "AB", spec=14, c210=1, c218=100, stack=[101, 0, 5], length=101)
        self.assertEqual(self.check(c)[0]["status"], 0x35)
        c = base_case("create", "AB", spec=14, c210=1, c218=100, stack=[100, 0, 5], length=100)
        self.assertEqual(self.check(c)[0]["status"], 4)

    def test_forwarded_gas(self):
        for fam in ("AB", "C"):
            got, want, d = self.check(base_case("create", fam, gas=100000 + 64 * 5, c68=0, c60=0, c50=0))
            self.assertEqual(d, [])
            self.assertEqual(got["gas"], (100000 + 64 * 5 - 0) // 64)

    def test_pending_replacement(self):
        for fam in ("AB", "C"):
            for pend in (dict(pend_tag=0, pend_b8=0), dict(pend_tag=0, pend_b8=1, pend_c0=tool.ARCBOX, arc_cnt=1, arc_vt=1),
                         dict(pend_tag=0, pend_b8=2, pend_c0=tool.PBOX), dict(pend_tag=1, pend_b8=tool.FAKEVT, pend_c0=3, pend_c8=4)):
                c = base_case("create2", fam, **dict(dict(box_30=11, box_38=12, arc_58=1, arc_60=2, arc_cnt=1, arc_vt=1), **pend))
                got, want, d = self.check(c)
                self.assertEqual(d, [])
                self.assertEqual(got["pend"][0], 2)
                self.assertEqual(got["pend"][2], 0)


class NegativeControls(unittest.TestCase):
    def test_model_mutants_are_detected(self):
        ks = list(range(0, 1500))
        cases = [tool.make_case(k) for k in ks]
        reals = [tool.digest(real(c)) for c in cases]
        for scope, name, _ in tool.MODEL_MUTANTS:
            if scope != "main":
                continue
            hit = any(tool.digest(tool.model_handler(c, SH, frozenset((name,)))) != r for c, r in zip(cases, reals))
            self.assertTrue(hit, name)

    def test_corrupted_code_bytes_are_detected(self):
        f = tool.HANDLERS["AB"]["create"]
        sites = [s for s in tool.code_sites(IMAGE, EXT) if s[0] == f]
        self.assertGreaterEqual(len(sites), 3)
        pool = [c for c in (tool.make_case(k) for k in range(400)) if tool.HANDLERS[c["fam"]][c["kind"]] == f]
        for _, what, at, newbyte in sites[:3]:
            found = False
            for c in pool:
                want = tool.digest(real(c))
                m = tool.Machine(IMAGE)
                try:
                    got = tool.digest(tool.run_handler(SH, m, c, f, override={at: newbyte}))
                except tool.ToolError:
                    found = True
                    break
                if got != want:
                    found = True
                    break
            self.assertTrue(found, what)

    def test_out_of_range_inputs_are_refused(self):
        with self.assertRaises(tool.ToolError):
            tool.run_handler(SH, tool.Machine(IMAGE), base_case(), tool.HANDLERS["AB"]["create"] + 3)
        with self.assertRaises(tool.ToolError):
            IMAGE.read(0x1, 8)
        with self.assertRaises(tool.ToolError):
            IMAGE.code(0x10, 4)

    def test_tamper_is_not_equal_to_model(self):
        c = base_case("create", "AB")
        got = real(c)
        wrong = tool.model_handler(dict(c, gas=c["gas"] - 1), SH)
        self.assertNotEqual(tool.diff(got, wrong), [])


class Generation(unittest.TestCase):
    def test_measure_file_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "x"
            old = (tool.N_MAIN, tool.N_RESIZE, tool.CTL_MAIN, tool.CTL_RESIZE)
            tool.N_MAIN, tool.N_RESIZE, tool.CTL_MAIN, tool.CTL_RESIZE = 600, 100, 600, 100
            try:
                summary = tool.generate(out)
            finally:
                tool.N_MAIN, tool.N_RESIZE, tool.CTL_MAIN, tool.CTL_RESIZE = old
            self.assertEqual(summary["mismatches"], 0)
            m = json.loads((out / "measure.json").read_text())
            self.assertGreaterEqual(m["negative_controls"], m["negative_detected"])
            self.assertEqual(m["cases"], 700)



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("evm_create_opcodes_115", _Path(__file__).resolve().parents[1] / "tools" / "evm_create_opcodes_115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")



class SpecDomainsTest(unittest.TestCase):
    """Spec-only checks: model state the harness cannot spell is refused
    with ValueError instead of aliasing honest cases or crashing."""

    def test_out_of_domain_inputs_are_refused(self):
        def state(**kw):
            s = tool.fresh_state(base_case(), SH)
            s.update(kw)
            return lambda: tool.create_model("create", "AB", s)

        def missing(field):
            c = base_case()
            del c[field]
            return lambda: tool.model_handler(c, SH)

        bad = [
            lambda: tool.model_handler(base_case(spec=256), SH),
            lambda: tool.model_handler(base_case(spec=-1), SH),
            lambda: tool.model_handler(base_case(spec=14.0), SH),
            lambda: tool.model_handler(base_case(spec=True), SH),
            lambda: tool.model_handler(base_case(static=256), SH),
            lambda: tool.model_handler(base_case(static=-1), SH),
            lambda: tool.model_handler(base_case(gas=-1), SH),
            lambda: tool.model_handler(base_case(gas=tool.M64 + 1), SH),
            lambda: tool.model_handler(base_case(gas=1.5), SH),
            lambda: tool.model_handler(base_case(mem_words=-1), SH),
            lambda: tool.model_handler(base_case(base=-32), SH),
            lambda: tool.model_handler(base_case(base=tool.M64 + 1), SH),
            lambda: tool.model_handler(base_case(cell_len=-1), SH),
            lambda: tool.model_handler(base_case(cell_len=tool.MEMSZ + 65), SH),
            lambda: tool.model_handler(base_case(cell_cap=-1), SH),
            lambda: tool.model_handler(base_case(stack=[64, 0, -1]), SH),
            lambda: tool.model_handler(base_case(stack=[64, 0, 1 << 256]), SH),
            lambda: tool.model_handler(base_case(stack=[-1, 0, 5]), SH),
            lambda: tool.model_handler(base_case(stack=[0] * 25), SH),
            lambda: tool.model_handler(base_case(stack=(64, 0, 5)), SH),
            lambda: tool.model_handler(base_case("create2", stack=[-1, 64, 0, 5]), SH),
            lambda: tool.model_handler(base_case(addr=bytes(19)), SH),
            lambda: tool.model_handler(base_case(addr=list(range(20))), SH),
            lambda: tool.model_handler(base_case(membuf=b"\x00" * (tool.MEMSZ + 65)), SH),
            lambda: tool.model_handler(base_case(membuf=[0] * 10), SH),
            lambda: tool.model_handler(base_case(kind="bogus"), SH),
            lambda: tool.model_handler(base_case(fam="ZZ"), SH),
            lambda: tool.model_handler(base_case(), SH, mut=frozenset(["bogus_mutant"])),
            lambda: tool.model_handler(base_case(static=1), SH, mut="static_ignored"),
            lambda: tool.model_handler(base_case(c70=-1), SH),
            lambda: tool.model_handler(base_case(c58=-1), SH),
            lambda: tool.model_handler(base_case(c210=256), SH),
            lambda: tool.model_handler(base_case(c268=256), SH),
            lambda: tool.model_handler(base_case(c200=1.0), SH),
            lambda: tool.model_handler(base_case(r190=-1), SH),
            lambda: tool.model_handler(base_case(pend_tag=256), SH),
            lambda: tool.model_handler(base_case(b149=256), SH),
            lambda: tool.model_handler(base_case(alloc_fail=-1), SH),
            lambda: tool.model_handler(base_case(odd=-1), SH),
            lambda: tool.model_handler(base_case(arc_vt=2), SH),
            lambda: tool.word_count(-1),
            lambda: tool.word_count(tool.M64 + 1),
            lambda: tool.word_count(1.5),
            lambda: tool.mem_cost(-1, 3, 512),
            lambda: tool.mem_cost(5, -1, 512),
            lambda: tool.mem_cost(5, 3, 512.0),
            lambda: tool.sat_i64_add(-1, 0),
            lambda: tool.sat_i64_add(1 << 64, 0),
            lambda: tool.u256_limbs(-1),
            lambda: tool.u256_limbs(1 << 256),
            lambda: tool.model_resize(base_case(), SH, -1),
            lambda: tool.model_resize(base_case(), SH, 1.5),
            state(gas=-1),
            state(spec=256),
            state(stack=[64, 0, -1]),
            lambda: tool.create_model("bogus", "AB", tool.fresh_state(base_case(), SH)),
            missing("gas"),
            missing("stack"),
            lambda: tool.model_handler([1, 2], SH),
        ]
        for i, call in enumerate(bad):
            with self.assertRaises(ValueError, msg="case %d" % i):
                call()

    def test_honest_spec_cases_are_unchanged(self):
        self.assertEqual(tool.word_count(0), 0)
        self.assertEqual(tool.word_count(tool.M64), 1 << 59)
        self.assertEqual(tool.mem_cost(10, 3, 512), 30)
        self.assertIsNone(tool.mem_cost(10, 3, 0))
        self.assertEqual(tool.sat_i64_add((1 << 63) - 1, 3), (1 << 63) - 1)
        self.assertEqual(tool.u256_limbs(5), [5, 0, 0, 0])
        self.assertEqual(tool.model_handler(base_case(), SH)["status"], 4)
        self.assertEqual(tool.model_handler(base_case(spec=255), SH)["status"], 4)
        self.assertEqual(tool.model_handler(base_case(spec=0), SH)["status"], 4)
        self.assertEqual(tool.model_handler(base_case(stack=[1 << 64, 0, 5]), SH)["status"], 0x24)
        self.assertEqual(tool.model_handler(base_case(stack=[10, 0, (1 << 256) - 1]), SH)["status"], 4)
        self.assertEqual(tool.model_handler(base_case(static=1), SH, mut=frozenset(["static_ignored"]))["status"], 4)
        self.assertEqual(tool.model_resize(base_case(), SH, 1 << 59)["status"], 0x21)
        self.assertEqual(tool.model_resize(base_case(gas=tool.M64, c50=0), SH, 1 << 59)["status"], ("panic", tool.RESIZE_MSG["words"]))
        for k in range(0, 500, 17):
            tool.model_handler(tool.make_case(k), SH)


import struct as _struct


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = tool.Image.__new__(tool.Image)
        data = bytearray(0x100)
        _struct.pack_into("<I", data, 0, 0)
        data[16:20] = b"foo\0"
        _struct.pack_into("<Q", data, 0x40, 0x1122334455667788)
        img.data = bytes(data)
        img.secs = [{"name": ".dynsym", "offset": 0},
                    {"name": ".dynstr", "offset": 16},
                    {"name": ".text", "address": 0x1000, "offset": 0, "size": 0x100}]
        img.mapped = [(0x1000, 0, 0x100, ".text")]
        img.relative, img.imports = {}, {0x2000: 0}
        img.text = img.secs[2]
        return img

    def test_deleted_image_fields_refused(self):
        img = self._image()
        self.assertEqual(img.import_name(0x2000), "foo")
        self.assertEqual(img.section_of(0x1000), (".text", 0))
        self.assertEqual(img.read(0x1000, 4), img.data[:4])
        self.assertEqual(img.word(0x1040), 0x1122334455667788)
        self.assertEqual(img.code(0x1000, 4), img.data[:4])
        for field, call in (("secs", lambda i: i.import_name(0x2000)),
                            ("imports", lambda i: i.import_name(0x2000)),
                            ("data", lambda i: i.import_name(0x2000)),
                            ("mapped", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("mapped", lambda i: i.read(0x1000, 4)),
                            ("relative", lambda i: i.word(0x1040)),
                            ("text", lambda i: i.code(0x1000, 4)),
                            ("data", lambda i: i.code(0x1000, 4))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)



class Surrogate1145Test(unittest.TestCase):
    def test_refuses_malformed_input_1145(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate(tool.pathlib.Path('\ud800'))
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate('')
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate('\ud800')
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main(['\ud800'])
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main(['--out', '\ud800'])
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main('--out')
        with self.assertRaises(SystemExit) as _help:
            tool.main(['--help'])
        self.assertEqual(_help.exception.code, 0)

def _pinned_constants_refused_1015():
    # M64 rebound saturated memory gas at another width, RET_* rebound
    # spelled substituted statuses, SLOTS/TABLES/HANDLERS/SIZES rebound
    # changed dispatch, EMPTY_VT/MSG/RESIZE_MSG rebound changed vtables
    # and panic addresses, BOXSZ/NO_PENDING/record layout rebound
    # changed the queued request; any name deleted crashed raw. The
    # names could be rebound or deleted unchecked.
    import evm_create_opcodes_115 as mod
    names = ('M32', 'M64', 'M128', 'TABLES', 'SLOTS', 'HANDLERS', 'SIZES',
             'EMPTY_VT', 'MSG', 'RESIZE_MSG', 'BOXSZ', 'RET_STATIC',
             'RET_UNDERFLOW', 'RET_BIG', 'RET_GAS', 'RET_MEMGAS',
             'RET_SPEC', 'RET_LIMIT', 'RET_OK', 'NO_PENDING', 'DEF_COMMON',
             'DEF_SALT')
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
        mod.SLOTS = {}
        try:
            refused()
        finally:
            mod.SLOTS = saved['SLOTS']
        del mod.MSG
        try:
            refused()
        finally:
            mod.MSG = saved['MSG']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.mem_cost(32, 3, 512) == 98
    assert mod.mem_cost(1 << 32, 1, (1 << 64) - 1) == (1 << 32) + 1
    assert mod.word_count(33) == 2
    assert mod.sat_i64_add((1 << 63) - 1, 1) == (1 << 63) - 1
    assert mod.SLOTS == {'create': 0xf0, 'create2': 0xf5}
    assert mod.RET_OK == 4 and mod.BOXSZ == 0xc8


class PinnedConstantsRefused1015(unittest.TestCase):
    def test_pinned_constants_refused_1015(self):
        _pinned_constants_refused_1015()

if __name__ == "__main__":
    unittest.main()
