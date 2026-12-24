"""Tests for tools/evm_block_header_vec_115.py (node #115 inline-Vec EVM block header serializer + field writers).

The binary must be present; nothing here is skipped. The tool never executes the binary.
"""
import hashlib
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_block_header_vec_115 as t  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "evm-block-header-vec-serializer-115"
GENERATED = ("bodies.tsv", "cases-sample.tsv", "controls.tsv", "fields.tsv", "stubs.tsv", "summary.json",
             "unreached.tsv")


def small_cases():
    return t.all_cases(per_body=40, head_cases=240)


class Shared:
    image = None
    ext = None
    cases = None

    @classmethod
    def load(cls):
        if cls.image is None:
            data = t.BINARY.read_bytes()
            assert hashlib.sha256(data).hexdigest() == t.SHA256
            cls.image = t.Image(data)
            cls.ext = t.extents(cls.image)
            cls.cases = small_cases()
        return cls


def run_one(c):
    s = Shared.load()
    m = t.machine(s.image)
    return t.run_case(m, c)


def head_case(flag, words=(0, 0, 0, 0), tags=(0, 0, 0, 0), cap_slack=200):
    """A fault-free block header case with chosen flag and option tags (word 0, +0x10, +0x20, +0x30 and bytes
    +0x27c, +0x29d, +0x2be, +0x2df)."""
    st = bytearray(range(256)) * 3
    for off, w in zip((0x0, 0x10, 0x20, 0x30), words):
        t.put(st, off, 8, w)
    for off, b in zip((0x27c, 0x29d, 0x2be, 0x2df), tags):
        st[off] = b
    ser = bytearray(0x20)
    ser[t.VFLAG_AT] = flag
    c = {"body": t.HEAD, "k": 1, "st": st, "ser": ser, "flag": flag, "prefix": b"", "cap": cap_slack, "extra": 0,
         "fault": -1, "plan": [], "okplan": []}
    s = t.Stream("test-head")
    for _ in range(200):
        calls = t.model(c)[0]
        if len(calls) <= len(c["plan"]):
            break
        for rec in calls[len(c["plan"]):]:
            ok, bad = t.plan_words(s, t.ROLE_KIND[rec[0]])
            c["okplan"].append(ok)
            c["plan"].append(bad)
    return c


class GeneratedFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="evm-block-header-vec-"))
        cls.summary = t.generate(cls.tmp / "out")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_regenerated_files_equal_committed(self):
        for name in GENERATED:
            with self.subTest(name=name):
                self.assertEqual((self.tmp / "out" / name).read_bytes(), (PACKET / name).read_bytes())

    def test_manifest_lists_every_file(self):
        rows = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            rows[name] = digest
        files = sorted(p.name for p in PACKET.iterdir() if p.name != "MANIFEST.sha256")
        self.assertEqual(sorted(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_summary_scale(self):
        s = self.summary
        self.assertEqual(s["binary_sha256"], t.SHA256)
        self.assertEqual(s["mismatches"], 0)
        self.assertGreaterEqual(s["cases"], 10000)
        self.assertEqual(s["cases"], 28000)
        self.assertEqual(s["head_cases"], 8000)
        self.assertGreaterEqual(s["controls"], 30)
        self.assertEqual(s["controls"], s["controls_detected"])
        self.assertEqual(s["body_instructions"], s["body_instructions_reached"])
        self.assertEqual(s["bodies"], 21)

    def test_every_body_has_ok_and_error_cases(self):
        for body, d in self.summary["per_body"].items():
            with self.subTest(body=body):
                self.assertGreater(d["ok"], 0)
                self.assertGreater(d["error"], 0)
                self.assertGreater(d["flag_one"], 0)
                self.assertGreater(d["flag_zero"], 0)
                self.assertGreater(d["flag_other"], 0)


class StaticChecks(unittest.TestCase):
    def setUp(self):
        Shared.load()

    def test_head_row(self):
        r = t.head_row(Shared.image, Shared.ext)
        self.assertEqual((r["va"], r["size"], r["insns"]), (0x22da880, 1661, 375))
        self.assertEqual(r["names"], 13)  # 3 inline markers + 10 lea/len name texts

    def test_writer_rows(self):
        tests = {}
        for va in sorted(t.WRITERS):
            r = t.writer_row(Shared.image, Shared.ext, va)
            tests.setdefault(r["test"], []).append(va)
        self.assertEqual(len(tests["==1"]), 11)
        self.assertEqual(len(tests["!=0"]), 9)

    def test_wrong_flag_test_rejected(self):
        va = 0x2339730
        saved = t.WRITERS[va]
        try:
            t.WRITERS[va] = (saved[0], saved[1], "one") + saved[3:]
            with self.assertRaises(t.ToolError):
                t.writer_row(Shared.image, Shared.ext, va)
        finally:
            t.WRITERS[va] = saved

    def test_wrong_inline_name_length_rejected(self):
        va = 0x23399c0
        saved = t.WRITERS[va]
        try:
            t.WRITERS[va] = ("nonces",) + saved[1:]
            with self.assertRaises(t.ToolError):
                t.writer_row(Shared.image, Shared.ext, va)
        finally:
            t.WRITERS[va] = saved

    def test_wrong_head_field_order_rejected(self):
        saved = t.HEAD_FIELDS
        try:
            rows = list(saved)
            rows[8], rows[9] = rows[9], rows[8]
            t.HEAD_FIELDS = tuple(rows)
            with self.assertRaises(t.ToolError):
                t.head_row(Shared.image, Shared.ext)
        finally:
            t.HEAD_FIELDS = saved

    def test_body_without_fde_rejected(self):
        saved = dict(t.WRITERS)
        try:
            t.WRITERS[0x2339731] = saved[0x2339730]
            t.BODIES = (t.HEAD,) + tuple(sorted(t.WRITERS))
            with self.assertRaises(t.ToolError):
                t.extents(Shared.image)
        finally:
            t.WRITERS.clear()
            t.WRITERS.update(saved)
            t.BODIES = (t.HEAD,) + tuple(sorted(t.WRITERS))

    def test_digest_mismatch_rejected(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="evm-block-header-bin-"))
        saved = t.BINARY
        try:
            data = bytearray(saved.read_bytes()[:4096])
            data[100] ^= 1
            bad = tmp / "hl-node"
            bad.write_bytes(bytes(data))
            t.BINARY = bad
            with self.assertRaises(t.ToolError):
                t.generate(tmp / "out", per_body=1, head_cases=1)
            self.assertFalse((tmp / "out").exists())
        finally:
            t.BINARY = saved
            shutil.rmtree(tmp, ignore_errors=True)


class Behaviour(unittest.TestCase):
    def setUp(self):
        Shared.load()

    def test_small_set_matches(self):
        _, bad, _ = t.evaluate(Shared.image, Shared.cases)
        self.assertEqual(bad, [])

    def test_every_model_mutant_detected(self):
        for mut in t.MODEL_MUTANTS:
            with self.subTest(mut=mut):
                _, bad, _ = t.evaluate(Shared.image, Shared.cases, frozenset([mut]), stop_on_first=True)
                self.assertTrue(bad, mut)

    def test_byte_flips_detected(self):
        sites = t.byte_sites(Shared.image, Shared.ext)
        self.assertGreaterEqual(len(sites), 90)
        by = {}
        for c in t.all_cases():  # the full default set: some spare-capacity flips need exact boundary cases
            by.setdefault(c["body"], []).append(c)
        for s in sites[::7]:
            with self.subTest(site=hex(s["at"])):
                _, bad, _ = t.evaluate(Shared.image, by[s["body"]], override={s["at"]: s["old"] ^ s["xor"]},
                                       stop_on_first=True)
                self.assertTrue(bad)

    def test_flag_two_gives_map_with_partial_names(self):
        c = head_case(2)
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        appended = got["buf"]
        self.assertEqual(got["calls"][0][0], "hdr_map")
        for absent in (b"parentHash", b"sha3Uncles", b"miner", b"logsBloom", b"number", b"gasLimit", b"nonce"):
            self.assertNotIn(absent, appended)
        names = [r[2] for r in got["calls"] if r[0] == "vec_str"]
        self.assertEqual(names, [b"receiptsRoot", b"difficulty", b"mixHash"])
        self.assertNotIn(b"stateRoot", names)

    def test_flag_one_writes_every_name(self):
        c = head_case(1, words=(1, 1, 1, 1), tags=(1, 1, 1, 1))
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        text = got["buf"] + b"".join(r[2] for r in got["calls"] if r[0] == "vec_str")
        for name in (b"parentHash", b"sha3Uncles", b"miner", b"stateRoot", b"transactionsRoot", b"receiptsRoot",
                     b"logsBloom", b"difficulty", b"number", b"gasLimit", b"gasUsed", b"timestamp", b"mixHash",
                     b"nonce", b"baseFeePerGas", b"withdrawalsRoot", b"blobGasUsed", b"excessBlobGas",
                     b"parentBeaconBlockRoot", b"requestsHash", b"blockAccessListHash", b"slotNumber"):
            self.assertIn(name, text)
        self.assertEqual(got["calls"][0][3], 16 + 4 + 3)

    def test_flag_zero_array_without_names(self):
        c = head_case(0, words=(1, 0, 0, 0))
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        self.assertEqual(got["calls"][0][:2], ("hdr_seq", "stk"))
        self.assertFalse([r for r in got["calls"] if r[0] == "vec_str"])
        self.assertNotIn(b"baseFeePerGas", got["buf"])

    def test_non_canonical_option_word_counted_and_nil(self):
        # word 0 = 2: present for the head (!= 0), counted as 16 + 0 (no -1), but the writer's dword test (== 1)
        # fails, so the field is serialized as nil 0xc0 right after its name
        c = head_case(2, words=(2, 0, 0, 0))
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        self.assertEqual(got["calls"][0][3], 16)
        self.assertIn(b"\xadbaseFeePerGas\xc0", got["buf"])

    def test_header_count_uses_raw_tags_and_wraps(self):
        st = bytearray(0x300)
        t.put(st, 0x10, 8, 0xffffffff)
        st[0x27c] = 0xff
        self.assertEqual(t.header_count(st), (16 - 1 + 0xffffffff + 0xff) & 0xffffffff)
        t.put(st, 0x10, 8, 1 << 32)
        self.assertEqual(t.header_count(st), 16 - 1 + 0xff)

    def test_header_error_returns_slot_words(self):
        c = head_case(1)
        c["fault"] = 0
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        self.assertEqual(got["result"][:8], t.ERR_TAG.to_bytes(8, "little"))
        self.assertEqual(got["result"][8:16], c["plan"][0][0].to_bytes(8, "little"))

    def test_reserve_rule(self):
        # spare capacity 0 before the first inline marker: reserve(1) then reserve(10) for "parentHash"
        c = head_case(1, cap_slack=0)
        c["cap"] = 0
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        reserves = [r for r in got["calls"] if r[0] == "vec_reserve"]
        self.assertEqual(reserves[:2], [("vec_reserve", 0, 1), ("vec_reserve", 1, 10)])

    def test_access_list_passes_newtype_name(self):
        va = 0x233b630
        c = t.writer_case(t.Stream("test-access-list"), va, 1)
        got = run_one(c)
        self.assertIsNone(t.compare(c, t.model(c), got))
        self.assertEqual(got["calls"][-1][3], b"AccessList")

    def writer_case(self, va, flag, tag, name=None):
        """A fault-free direct writer case: flag byte, option tag at the field (dword/qword word or byte)."""
        st = bytearray(range(256)) * 3
        key, how, test, shape, role = t.WRITERS[va]
        if shape in ("opt_dword", "opt_qword"):
            t.put(st, t.WRITER_OFF, 8, tag)
        elif shape == "opt_byte":
            st[t.WRITER_OFF] = tag
        ser = bytearray(0x20)
        ser[t.VFLAG_AT] = flag
        c = {"body": va, "k": 1, "st": st, "ser": ser, "flag": flag, "prefix": b"\x01\x02", "cap": 64, "extra": 0,
             "fault": -1, "plan": [], "okplan": [], "off": t.WRITER_OFF}
        if how == "str":
            c["name"] = name or "mixHash"
        s = t.Stream("test-writer")
        calls = t.model(c)[0]
        for rec in calls:
            ok, bad = t.plan_words(s, t.ROLE_KIND[rec[0]])
            c["okplan"].append(ok)
            c["plan"].append(bad)
        return c

    def test_each_writer_flag_rule(self):
        # flag 2: `!= 0` writers write their key, `== 1` writers do not; flag 1: all do; flag 0: none do
        for va, (key, how, test, shape, role) in sorted(t.WRITERS.items()):
            for flag in (0, 1, 2):
                with self.subTest(writer=hex(va), flag=flag):
                    c = self.writer_case(va, flag, 1)
                    got = run_one(c)
                    self.assertIsNone(t.compare(c, t.model(c), got))
                    keyed = (got["buf"][2:3] == bytes([0xa0 | len(key)]) if how == "inline"
                             else any(r[0] == "vec_str" for r in got["calls"]))
                    self.assertEqual(keyed, flag == 1 or (flag == 2 and test == "nz"))

    def test_option_writers_nil_for_every_tag_but_one(self):
        for va, (key, how, test, shape, role) in sorted(t.WRITERS.items()):
            if not shape.startswith("opt"):
                continue
            for tag in (0, 1, 2, 0x100000001):
                if shape == "opt_byte" and tag > 0xff:
                    continue
                with self.subTest(writer=hex(va), tag=tag):
                    c = self.writer_case(va, 0, tag)
                    got = run_one(c)
                    self.assertIsNone(t.compare(c, t.model(c), got))
                    present = tag != 0 if shape == "opt_qword" else (tag & 0xffffffff) == 1
                    self.assertEqual(got["buf"][2:] == b"\xc0", not present)

    def test_out_of_range_offset_is_not_silently_accepted(self):
        # a writer pointed outside the struct region reads unmapped memory: the evaluator must raise
        va = 0x2339730
        c = t.writer_case(t.Stream("test-range"), va, 2)
        c["off"] = t.ST_SIZE + 0x1000
        with self.assertRaises(t.ToolError):
            run_one(c)


class SpecDomainsTest(unittest.TestCase):
    """Out-of-domain model state must refuse with ValueError instead of aliasing an honest case."""

    def head(self):
        return t.head_case(t.Stream("spec-head"), 5)

    def writer(self, va):
        return t.writer_case(t.Stream("spec-writer"), va, 3)

    def mutated(self, c, **kw):
        c = dict(c)
        c.update(kw)
        return c

    def test_bad_head_cases_refused(self):
        base = self.head()
        ser_bad = bytearray(base["ser"])
        ser_bad[t.VFLAG_AT] = (base["flag"] + 1) % 256
        bad = [
            self.mutated(base, flag=256), self.mutated(base, flag=-1), self.mutated(base, flag=True),
            self.mutated(base, flag=1.0), self.mutated(base, flag="1"), self.mutated(base, flag=None),
            self.mutated(base, ser=ser_bad),
            self.mutated(base, st=base["st"][:0x100]), self.mutated(base, st=bytes(base["st"]) + b"x"),
            self.mutated(base, st=list(base["st"])), self.mutated(base, st=None),
            self.mutated(base, ser=base["ser"][:8]), self.mutated(base, ser=list(base["ser"])),
            self.mutated(base, body=t.HEAD + 1), self.mutated(base, body="head"), self.mutated(base, body=True),
            self.mutated(base, k=-1), self.mutated(base, k=True), self.mutated(base, k=1.0),
            self.mutated(base, prefix="abc"), self.mutated(base, prefix=b"x" * (t.BUF_SIZE + 1)),
            self.mutated(base, cap=len(base["prefix"]) - 1), self.mutated(base, cap=-1),
            self.mutated(base, cap=t.BUF_SIZE + 1), self.mutated(base, cap=1.0), self.mutated(base, cap=True),
            self.mutated(base, extra=-1), self.mutated(base, extra=True), self.mutated(base, extra=t.BUF_SIZE + 1),
            self.mutated(base, fault=-2), self.mutated(base, fault=True), self.mutated(base, fault=len(base["plan"])),
            self.mutated(base, fault=10 ** 6),
            self.mutated(base, plan="abc"), self.mutated(base, okplan=base["okplan"][:-1]),
            self.mutated(base, plan=[(-1, 0, 0)] + base["plan"][1:]),
            self.mutated(base, plan=[(1 << 64, 0, 0)] + base["plan"][1:]),
            self.mutated(base, plan=[(True, 0, 0)] + base["plan"][1:]),
            self.mutated(base, plan=[(1.5, 0, 0)] + base["plan"][1:]),
            self.mutated(base, plan=[(0, 0)] + base["plan"][1:]),
            self.mutated(base, plan=[[0, 0, 0]] + base["plan"][1:]),
            self.mutated(base, okplan=[(-1, 0, 0)] + base["okplan"][1:]),
        ]
        missing = dict(base)
        del missing["cap"]
        bad.append(missing)
        bad.append(self.mutated(base, bogus=1))
        for i, c in enumerate(bad):
            with self.subTest(case=i):
                with self.assertRaises(ValueError):
                    t.model(c)
        with self.assertRaises(ValueError):
            t.model(None)
        with self.assertRaises(ValueError):
            t.model(["not", "a", "dict"])

    def test_bad_mutants_refused(self):
        base = self.head()
        for mut in ("keys-when-nonzero", frozenset({"bogus"}), {"keys-when-nonzero"}, ["keys-when-nonzero"], None):
            with self.subTest(mut=repr(mut)):
                with self.assertRaises(ValueError):
                    t.model(base, mut)
                with self.assertRaises(ValueError):
                    t.header_count(base["st"], mut)

    def test_bad_writer_cases_refused(self):
        str_va = 0x233a150
        dword_va = 0x2339730
        inline_va = 0x23399c0
        sc = self.writer(str_va)
        dc = self.writer(dword_va)
        ic = self.writer(inline_va)
        bad = [
            self.mutated(sc, name=123), self.mutated(sc, name=None), self.mutated(sc, name="x" * 0x41),
            self.mutated(sc, off=-1), self.mutated(sc, off=t.ST_SIZE), self.mutated(sc, off=1.0),
            self.mutated(dc, off=t.ST_SIZE - 8), self.mutated(dc, off=True),
            self.mutated(ic, name="nonce"),
        ]
        no_name = dict(sc)
        del no_name["name"]
        bad.append(no_name)
        for i, c in enumerate(bad):
            with self.subTest(case=i):
                with self.assertRaises(ValueError):
                    t.model(c)

    def test_bad_helpers_refused(self):
        buf = bytearray(16)
        for call in (
            lambda: t.u(buf, -1, 8), lambda: t.u(buf, 9, 8), lambda: t.u(buf, 0, 3),
            lambda: t.u(buf, 0, 0), lambda: t.u([1, 2], 0, 1), lambda: t.u(buf, True, 1),
            lambda: t.put(buf, 0, 8, -1), lambda: t.put(buf, 0, 8, 1 << 64),
            lambda: t.put(buf, 0, 8, True), lambda: t.put(buf, -1, 8, 0),
            lambda: t.put(buf, 0, 3, 0), lambda: t.put(bytes(16), 0, 8, 0),
            lambda: t.header_count(b"short"), lambda: t.header_count([0] * t.ST_SIZE),
            lambda: t.result_bytes((1, 2)), lambda: t.result_bytes((-1,)),
            lambda: t.result_bytes((1 << 64,)), lambda: t.result_bytes([1]),
            lambda: t.Stream(123), lambda: t.Stream("x").take(-1), lambda: t.Stream("x").take(1.0),
            lambda: t.Stream("x").below(0), lambda: t.Stream("x").below(-1),
            lambda: t.Stream("x").pick(()), lambda: t.Stream("x").pick("abc"),
            lambda: t.plan_words(t.Stream("x"), "bogus"), lambda: t.plan_words(None, "nested"),
            lambda: t.base_case(t.Stream("x"), 0x1234, 0), lambda: t.base_case(t.Stream("x"), t.HEAD, -1),
            lambda: t.writer_case(t.Stream("x"), 0x1234, 0), lambda: t.all_cases(per_body=-1, head_cases=0),
        ):
            with self.assertRaises(ValueError):
                call()

    def test_honest_cases_still_model(self):
        for k in range(30):
            c = t.head_case(t.Stream(f"spec-honest-{k}"), k)
            calls, data, cap, ln, res = t.model(c)
            self.assertTrue(calls)
            self.assertEqual(ln, len(c["prefix"]) + len(data))
            self.assertEqual(len(t.result_bytes(res)), 24)
        for va in sorted(t.WRITERS):
            for k in range(5):
                c = t.writer_case(t.Stream(f"spec-w-{va:#x}-{k}"), va, k)
                calls, data, cap, ln, res = t.model(c)
                self.assertEqual(ln, len(c["prefix"]) + len(data))
                self.assertEqual(len(t.result_bytes(res)), 24)
        buf = bytearray(16)
        t.put(buf, 0, 8, 0x1122334455667788)
        self.assertEqual(t.u(buf, 0, 8), 0x1122334455667788)
        self.assertEqual(t.u(bytes(buf), 0, 4), 0x55667788)
        st = bytearray(t.ST_SIZE)
        self.assertEqual(t.header_count(st), 0x10 - 1)
        cases = t.all_cases(per_body=2, head_cases=3)
        self.assertEqual(len(cases), 3 + 2 * len(t.WRITERS))
        for c in cases:
            t.model(c)



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("evm_block_header_vec_115", _Path(__file__).resolve().parents[1] / "tools" / "evm_block_header_vec_115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")


class DeletedImageFieldTests(unittest.TestCase):
    def make_image(self):
        img = object.__new__(t.Image)
        img.data = bytes(64)
        img.secs = []
        img.mapped = [(0x1000, 0, 64, '.text')]
        img.relative = {}
        img.imports = {}
        img.text = dict(name='.text', type=1, address=0x1000, size=64, offset=0)
        return img

    def test_deleted_image_fields_refused(self):
        img = self.make_image()
        self.assertEqual(img.section_of(0x1000), ('.text', 0))
        self.assertEqual(img.read(0x1000, 4), bytes(4))
        self.assertEqual(img.word(0x1000), 0)
        self.assertEqual(img.code(0x1000, 4), bytes(4))
        for field, call in (('mapped', lambda i: i.section_of(0x1000)),
                            ('data', lambda i: i.read(0x1000, 4)),
                            ('relative', lambda i: i.word(0x1000)),
                            ('text', lambda i: i.code(0x1000, 4)),
                            ('secs', lambda i: i.import_name(0x1000)),
                            ('imports', lambda i: i.import_name(0x1000))):
            img = self.make_image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)



class Surrogate1245Test(unittest.TestCase):
    def test_refuses_malformed_input_1245(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate(t.pathlib.Path('\ud800'))
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('')
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('\ud800')
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('out', per_body=-1)
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('out', head_cases=True)
        with self.assertRaisesRegex(t.ToolError, "generate"):
            t.generate('out', per_body='\ud800')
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

def _pinned_constants_refused_0945():
    # HEADER_TERMS rebound changed the map/array length,
    # HEAD_FIELDS/WRITERS/NEWTYPE_NAME rebound changed field order and
    # writer arms, NIL/WRITER_OK/tags rebound changed appended bytes and
    # the result record, HEAD/ST_SIZE rebound changed dispatch and the
    # accepted struct size; any name deleted crashed raw. The names
    # could be rebound or deleted unchecked.
    import evm_block_header_vec_115 as mod
    names = ('HEAD', 'HEADER_TERMS', 'HEAD_FIELDS', 'WRITERS',
             'NEWTYPE_NAME', 'NIL', 'WRITER_OK', 'ERR_TAG', 'OK_TAG',
             'ST_SIZE')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.header_count(bytes(0x300))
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
        mod.HEADER_TERMS = ()
        try:
            refused()
        finally:
            mod.HEADER_TERMS = saved['HEADER_TERMS']
        del mod.HEAD_FIELDS
        try:
            refused()
        finally:
            mod.HEAD_FIELDS = saved['HEAD_FIELDS']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.header_count(bytes(0x300)) == 15
    _st = bytearray(0x300)
    _st[0] = 1
    assert mod.header_count(bytes(_st)) == 16
    _st[0x27c] = 2
    assert mod.header_count(bytes(_st)) == 18
    assert mod.NIL == 0xc0 and mod.WRITER_OK == 2
    assert mod.OK_TAG == 0x8000000000000004


class PinnedConstantsRefused0945(unittest.TestCase):
    def test_pinned_constants_refused_0945(self):
        _pinned_constants_refused_0945()

if __name__ == "__main__":
    unittest.main()
