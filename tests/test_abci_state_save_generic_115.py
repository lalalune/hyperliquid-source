import copy
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import abci_state_save_generic_115 as tool  # noqa: E402

IMAGE = tool.load_image()


def run(start, case, image=IMAGE):
    return tool.run_body(image, start, case)


class StaticFacts(unittest.TestCase):
    def test_digest_pinned(self):
        self.assertEqual(hashlib.sha256(tool.TARGET.read_bytes()).hexdigest(), tool.SHA256)

    def test_bad_digest_rejected(self):
        saved = tool.SHA256
        tool.SHA256 = "0" * 64
        try:
            with self.assertRaises(tool.Fail):
                tool.load_image()
        finally:
            tool.SHA256 = saved

    def test_fde_starts(self):
        for start in tool.BODIES:
            self.assertEqual(tool.body_insns(IMAGE, start)[0], start)

    def test_non_fde_start_rejected(self):
        with self.assertRaises(tool.Fail):
            tool.body_insns(IMAGE, tool.SAVE_A + 1)

    def test_slot_targets(self):
        self.assertEqual(IMAGE.slots[tool.SLOTS["norm"]], 0x5CAB560)
        self.assertEqual(IMAGE.slots[tool.SLOTS["prep"]], tool.PREP)
        self.assertEqual(IMAGE.slots[tool.SLOTS["write"]], tool.WRITE)

    def test_literals(self):
        consts = tool.save_consts(IMAGE, tool.SAVE_A)
        self.assertEqual(tool.rodata_bytes(IMAGE, consts["rmp"], 3), b"rmp")
        self.assertEqual(tool.rodata_bytes(IMAGE, consts["indent"], 2), b"  ")
        twin = tool.save_consts(IMAGE, tool.SAVE_B)
        self.assertEqual(tool.rodata_bytes(IMAGE, twin["rmp"], 3), b"rmp")
        self.assertEqual(tool.rodata_bytes(IMAGE, twin["indent"], 2), b"  ")


class SaveBodies(unittest.TestCase):
    def test_dev_null_skips_everything(self):
        for start in (tool.SAVE_A, tool.SAVE_B):
            self.assertEqual(run(start, tool.save_case(b"/dev/null", b"x.rmp")), ("ret", (), 0))

    def test_extension_selects_format(self):
        for start in (tool.SAVE_A, tool.SAVE_B):
            for norm, rmp in ((b"a.rmp", True), (b"a.RMP", True), (b"a.json", False), (b".rmp", False),
                              (b"..", False), (b"a.", False), (b"rmp", False)):
                got = run(start, tool.save_case(b"p", norm))
                names = [row[0] for row in got[1]]
                self.assertEqual("ser_rmp" in names, rmp, (start, norm))
                self.assertEqual("ser_json" in names, not rmp, (start, norm))

    def test_normaliser_failure_is_json(self):
        got = run(tool.SAVE_A, tool.save_case(b"p", None))
        self.assertIn("ser_json", [row[0] for row in got[1]])
        self.assertNotIn("eq", [row[0] for row in got[1]])

    def test_prep_error_skips_write_and_frees(self):
        got = run(tool.SAVE_A, tool.save_case(b"p", b"a.rmp", prep_err=0x1234))
        self.assertEqual(got[2], 0x1234)
        self.assertEqual([row[0] for row in got[1]][-2:], ["prep", "free"])

    def test_write_error_is_returned_after_free(self):
        got = run(tool.SAVE_B, tool.save_case(b"p", b"a.json", write_err=0x99))
        self.assertEqual(got[2], 0x99)
        self.assertEqual([row[0] for row in got[1]][-3:], ["prep", "write", "free"])

    def test_oom_stops_at_allocation_failure(self):
        got = run(tool.SAVE_A, tool.save_case(b"p", b"a.json", oom=1))
        self.assertEqual(got[0], "oom")
        self.assertEqual(got[1][-1], ("oom", 1, 0x80))

    def test_json_capacity_marker_is_an_error(self):
        got = run(tool.SAVE_A, tool.save_case(b"p", b"a.json", cap=tool.NONE_CAP))
        self.assertEqual(got[2], tool.ERR_A_RET)
        self.assertNotIn("prep", [row[0] for row in got[1]])
        got = run(tool.SAVE_A, tool.save_case(b"p", b"a.rmp", cap=tool.NONE_CAP))
        self.assertIn("prep", [row[0] for row in got[1]])

    def test_twins_agree(self):
        for case in tool.save_cases()[::97]:
            a, b = run(tool.SAVE_A, case), run(tool.SAVE_B, case)
            self.assertEqual([r[0] for r in a[1]], [r[0] for r in b[1]])
            self.assertEqual(a[2], b[2])

    def test_reconstruction_matches_sample(self):
        for start in (tool.SAVE_A, tool.SAVE_B):
            for case in tool.save_cases()[::53]:
                self.assertEqual(run(start, case), tool.reconstruct(IMAGE, start, case))


class FileHelpers(unittest.TestCase):
    def test_prep_existing_directory_does_nothing(self):
        got = run(tool.PREP, tool.fs_case(b"a/b", isdir=1))
        self.assertEqual(got[2], 0)
        self.assertNotIn("mkdir", [row[0] for row in got[1]])

    def test_prep_only_low_byte_of_isdir_counts(self):
        got = run(tool.PREP, tool.fs_case(b"a/b", isdir=0x100))
        self.assertIn("mkdir", [row[0] for row in got[1]])

    def test_prep_creates_with_mode_0777_recursive(self):
        got = run(tool.PREP, tool.fs_case(b"a/b"))
        mk = [row for row in got[1] if row[0] == "mkdir"][0]
        self.assertEqual(mk[2:4], (0x1FF, 1))

    def test_prep_mkdir_error_goes_through_converter(self):
        got = run(tool.PREP, tool.fs_case(b"a/b", mkdir_err=77))
        self.assertEqual(got[2], tool.ERR_RET)
        self.assertEqual(got[1][-1][0], "err")

    def test_prep_parent_only_for_tags_7_to_9(self):
        for tag in range(0, 12):
            got = run(tool.PREP, tool.fs_case(b"a/b", tag=tag, parent=5))
            self.assertEqual("parent" in [r[0] for r in got[1]], tag in (7, 8, 9), tag)

    def test_write_open_error_skips_directory_work(self):
        got = run(tool.WRITE, tool.fs_case(b"a/b", open_err=9, join_cap=0x20))
        names = [row[0] for row in got[1]]
        self.assertEqual(got[2], tool.ERR2_RET)
        self.assertNotIn("norm", names)
        self.assertEqual(names[-1], "free")

    def test_write_renames_onto_original_path(self):
        got = run(tool.WRITE, tool.fs_case(b"a/b", tag=9, parent=3, tp_kind=0, isdir=1))
        rename = [row for row in got[1] if row[0] == "rename"][0]
        self.assertEqual(rename[3:], (tool.PATH_ADDR, 3))

    def test_write_mkdir_error_skips_rename(self):
        got = run(tool.WRITE, tool.fs_case(b"a/b", mkdir_err=4))
        self.assertEqual(got[2], tool.ERR1_RET)
        self.assertNotIn("rename", [row[0] for row in got[1]])

    def test_reconstruction_matches_sample(self):
        for start, cases in ((tool.PREP, tool.prep_cases()), (tool.WRITE, tool.write_cases())):
            for case in cases[::41]:
                self.assertEqual(run(start, case), tool.reconstruct(IMAGE, start, case))


class EqualityHelper(unittest.TestCase):
    def test_real_comparison_matches_model(self):
        for a, b in tool.eq_cases()[::7]:
            self.assertEqual(tool.run_eq(IMAGE, a, b), ("ret", tool.model_eq(a, b)))


class NegativeControls(unittest.TestCase):
    def test_every_wrong_model_is_caught(self):
        for start, names in tool.VARIANTS.items():
            cases = tool.case_groups()[start]
            for name in names:
                caught = any(tool.reconstruct(IMAGE, start, c, name) != run(start, c) for c in cases)
                self.assertTrue(caught, (hex(start), name))

    def test_wrong_equality_models_are_caught(self):
        for name in tool.EQ_VARIANTS:
            caught = any(tool.model_eq(a, b, name) != tool.run_eq(IMAGE, a, b)[1] for a, b in tool.eq_cases())
            self.assertTrue(caught, name)

    def test_flipped_jump_changes_behaviour(self):
        jump = tool.jcc_sites(IMAGE, tool.PREP)[0]
        mutant = tool.flipped(IMAGE, jump[1])
        differs = any(run(tool.PREP, c, mutant) != run(tool.PREP, c) for c in tool.prep_cases()[::13])
        self.assertTrue(differs)

    def test_corrupted_image_digest_is_not_accepted(self):
        data = bytearray(tool.TARGET.read_bytes()[:64])
        data[0] ^= 1
        self.assertNotEqual(hashlib.sha256(bytes(data)).hexdigest(), tool.SHA256)

    def test_out_of_range_address_rejected(self):
        with self.assertRaises(Exception):
            tool.body_insns(IMAGE, 0x10)

    def test_unknown_callee_stops_the_run(self):
        case = tool.save_case(b"p", b"a.rmp")
        m = tool.Machine(IMAGE, case, tool.SAVE_A)
        m.roles = {}
        tool.setup(m, case, tool.SAVE_A)
        with self.assertRaises(tool.cpu.Done):
            m.pc = tool.SAVE_A
            for _ in range(500):
                m.step()


class Generation(unittest.TestCase):
    def test_generate_is_deterministic_and_clean(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            sa, sb = tool.generate(a), tool.generate(b)
            self.assertEqual(sa["mismatches"], 0)
            self.assertEqual(sa["mutants"]["survived"], 0)
            self.assertGreaterEqual(sa["measure"]["cases"], 10000)
            self.assertGreaterEqual(sa["measure"]["negative_controls"], 30)
            self.assertEqual(sa["measure"]["negative_controls"], sa["measure"]["negative_detected"])
            self.assertTrue(sa["save_twins_agree"])
            for name in ("cases.tsv", "mutants.tsv", "calls.tsv", "summary.json", "measure.json"):
                self.assertEqual((pathlib.Path(a) / name).read_bytes(), (pathlib.Path(b) / name).read_bytes())
            self.assertEqual(json.loads((pathlib.Path(a) / "measure.json").read_text()), sa["measure"])



import signal


class _FakeInsn:
    def __init__(self, key, size, modrm=None, va=0, off=0, target=0):
        self.key, self.size, self.modrm, self.va, self.off, self.target = key, size, modrm, va, off, target


class _FakeImage:
    def __init__(self, insns, data=b'', slots=None):
        self._insns = insns
        self.data = data
        self.slots = slots or {}
        self.cache = {}

    def fde_of(self, start):
        return (start, start + 0x10)

    def fetch(self, va):
        return self._insns.get(va, _FakeInsn(0xCC, 1, va=va))

    def file_offset(self, va):
        return va


class CaseDomainRegressionTests(unittest.TestCase):
    CONSTS = {'rmp': 0x1111, 'indent': 0x2222}

    def test_equality_and_extension_helpers_require_exact_bytes(self):
        self.assertTrue(tool.eq_ignore_ascii_case(b'RMP', b'rmp'))
        for bad in ('RMP', [82, 77, 80], [True]):
            with self.assertRaises(tool.Fail):
                tool.eq_ignore_ascii_case(bad, b'rmp')
        with self.assertRaises(tool.Fail):
            tool.model_eq('RMP', b'rmp')
        self.assertEqual(tool.extension_of(b'a.rmp'), b'rmp')
        for bad in ('a.rmp', None):
            with self.assertRaises(tool.Fail):
                tool.extension_of(bad)
        with self.assertRaises(tool.Fail):
            tool.last_dot('a.rmp')

    def test_model_save_validates_reached_case_fields(self):
        self.assertEqual(tool.model_save(tool.SAVE_A, tool.save_case(b'p', b'a.rmp'), self.CONSTS)[0], 'ret')
        # /dev/null returns before norm/cap are read.
        self.assertEqual(tool.model_save(tool.SAVE_A, {'path': b'/dev/null'}, self.CONSTS), ('ret', (), 0))
        # The JSON fmt_err arm returns before prep_err is read.
        self.assertEqual(tool.model_save(tool.SAVE_A, {'path': b'p', 'norm': b'a.json', 'cap': 0x40,
                                                       'len': 7, 'oom': 0, 'fmt_err': 1}, self.CONSTS)[0], 'ret')
        for case in ({'path': b'p', 'norm': b'a.rmp'}, tool.save_case('p', b'a.rmp'),
                     tool.save_case(b'p', 'a.rmp'), tool.save_case(b'p', b'a.json', cap=float(tool.NONE_CAP)),
                     tool.save_case(b'p', b'a.rmp', fmt_err='false'), tool.save_case(b'p', b'a.rmp', cap=True)):
            with self.assertRaises(tool.Fail):
                tool.model_save(tool.SAVE_A, case, self.CONSTS)
        # A negative cap is the u64 word the evaluator loads, not a negative log value.
        got = tool.model_save(tool.SAVE_A, tool.save_case(b'p', b'a.rmp', cap=-1), self.CONSTS)
        self.assertEqual(got[1][-1], ('free', tool.BUF, tool.U64, 0))

    def test_model_prep_and_write_validate_native_widths(self):
        self.assertEqual(tool.model_prep(tool.fs_case(b'a/b', isdir=0x100))[1][-1][0], 'mkdir')
        self.assertEqual(tool.model_prep({'path': b'a/b', 'tag': 9, 'parent': 0, 'tp_kind': 0, 'isdir': 1})[0], 'ret')
        for case in (tool.fs_case(b'a/b', tag=7.0, parent=5), tool.fs_case(b'a/b', tag=0x107, parent=5),
                     tool.fs_case(b'a/b', isdir=1.0)):
            with self.assertRaises(tool.Fail):
                tool.model_prep(case)
        with self.assertRaises(tool.Fail):
            tool.model_write(tool.fs_case(b'a/b', tmp_cap='false'))
        with self.assertRaises(tool.Fail):
            tool.parent_choice(tool.fs_case(b'a', tag=7.0, parent=5))

    def test_reconstruct_refuses_unknown_bodies_and_variants(self):
        case = tool.fs_case(b'a/b')
        for start, variant in ((0x1234, None), (float(tool.PREP), None), (tool.PREP, 'bogus')):
            with self.assertRaises(tool.Fail):
                tool.reconstruct(None, start, case, variant)
        with self.assertRaises(tool.Fail):
            tool.request_row(0x1234, 0, b'p')

    def test_static_helpers_refuse_truncated_or_aliased_facts(self):
        img = _FakeImage({0x1000: _FakeInsn(0xCC, 1, va=0x1000)}, data=b'\x00' * 16)
        self.assertEqual(tool.body_insns(img, 0x1000)[2][0].key, 0xCC)
        stuck = _FakeImage({0x1000: _FakeInsn(0x90, 0, va=0x1000)})

        def alarm(signum, frame):
            raise TimeoutError('hang')

        old = signal.signal(signal.SIGALRM, alarm)
        signal.alarm(2)
        try:
            with self.assertRaises(tool.Fail):
                tool.body_insns(stuck, 0x1000)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        trunc = _FakeImage({}, data=b'\x00' * 14 + b'\x05\x01')
        with self.assertRaises(tool.Fail):
            tool.slot_of(trunc, _FakeInsn(0xFF, 6, modrm=14, va=0x1000))
        neg = _FakeImage({}, data=b'\x00' * 14 + b'\x05\x01\x00\x00\x00')
        with self.assertRaises(tool.Fail):
            tool.slot_of(neg, _FakeInsn(0xFF, 6, modrm=-5, va=0x1000))
        with self.assertRaises(tool.Fail):
            tool.slot_of(img, _FakeInsn(0xFF, 6, modrm=100, va=0x1000))
        none_modrm = _FakeImage({0x1000: _FakeInsn(0xFF, 6, modrm=None, va=0x1000)}, data=b'\x00' * 16)
        self.assertEqual(tool.call_rows(none_modrm, 0x1000), [])
        with self.assertRaises(tool.Fail):
            tool.save_consts(img, tool.SAVE_A)
        with self.assertRaises(tool.Fail):
            tool.roles_for(img, 0x1234)
        with self.assertRaises(tool.Fail):
            tool.flipped(img, -1)
        with self.assertRaises(tool.Fail):
            tool.flipped(img, 100)
        with self.assertRaises(tool.Fail):
            tool.rodata_bytes(img, 14, 8)


class RespelledFieldKeyTests(unittest.TestCase):
    def test_respelled_case_keys_refuse_on_read_arms(self):
        # A str-subclass key hash-equal to a field name is not
        # the stored field: respelled case fields refuse on the
        # arm that reads them, and unread arms stay unread.
        class Resp(str):
            pass

        def respell(case, *names):
            for name in names:
                case[Resp(name)] = case.pop(name)
            return case

        consts = {'rmp': 0x1111, 'indent': 0x2222}
        for name in ('path', 'norm', 'cap', 'len', 'fmt_err',
                     'prep_err', 'write_err'):
            case = respell(tool.save_case(b'p', b'a.rmp'), name)
            with self.assertRaises(tool.Fail, msg=name):
                tool.model_save(tool.SAVE_A, case, consts)
        case = respell(tool.save_case(b'p', b'a.json'), 'oom')
        with self.assertRaises(tool.Fail):
            tool.model_save(tool.SAVE_A, case, consts)
        # oom is unread on the rmp arm, and every field but
        # path is unread on the /dev/null arm.
        case = respell(tool.save_case(b'p', b'a.rmp'), 'oom')
        self.assertEqual(
            tool.model_save(tool.SAVE_A, case, consts)[0], 'ret')
        case = respell(tool.save_case(b'/dev/null', b'x.rmp'),
                       'norm', 'cap', 'len', 'fmt_err', 'oom',
                       'prep_err', 'write_err')
        self.assertEqual(tool.model_save(tool.SAVE_A, case, consts),
                         ('ret', (), 0))
        for name in ('path', 'tag', 'parent', 'tp_kind', 'isdir'):
            case = respell(tool.fs_case(b'a/b', tag=9, parent=5,
                                        tp_kind=0, isdir=1), name)
            with self.assertRaises(tool.Fail, msg=name):
                tool.model_prep(case)
        # mkdir_err is unread when the directory exists.
        case = respell(tool.fs_case(b'a/b', tag=9, parent=5,
                                    tp_kind=0, isdir=1), 'mkdir_err')
        self.assertEqual(tool.model_prep(case)[0], 'ret')
        for name in ('path', 'tmp_cap', 'fmt_cap', 'join_cap',
                     'open_err', 'tag', 'parent', 'tp_kind',
                     'isdir', 'rename_err'):
            case = respell(tool.fs_case(b'a/b', tag=9, parent=3,
                                        tp_kind=0, isdir=1), name)
            with self.assertRaises(tool.Fail, msg=name):
                tool.model_write(case)
        case = respell(tool.fs_case(b'a/b', tag=9, parent=3,
                                    tp_kind=0, isdir=1), 'mkdir_err')
        self.assertEqual(tool.model_write(case)[0], 'ret')
        self.assertEqual(
            tool.model_save(tool.SAVE_A,
                            tool.save_case(b'p', b'a.rmp'),
                            consts)[0], 'ret')


class DeletedFieldControls(unittest.TestCase):
    def _machine(self):
        machine = object.__new__(tool.Machine)
        machine.case, machine.start = {}, tool.SAVE_A
        machine.log, machine.roles = [], {}
        return machine

    def test_deleted_fields_refuse_with_value_error(self):
        # del machine.roles crashed call() with AttributeError
        # instead of the refusal other malformed state gets.
        machine = self._machine()
        del machine.roles
        with self.assertRaises(ValueError):
            machine.call(0x1000, 0x2000)
        machine = self._machine()
        del machine.log
        with self.assertRaises(ValueError):
            machine.call(0x1000, 0x2000)
        with self.assertRaises(tool.cpu.Done):
            self._machine().call(0x1000, 0x2000)


class PinnedConstants2315Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2315(self):
        # RMP_EXT=b'xyz' spelled a .rmp path as JSON;
        # NONE_CAP=0 wrote the capacity marker out instead of
        # the JSON error; SER_ERR_WORDS=(0, 0) / JSON_ERR=0
        # spelled the error rows with zero words; ARG4=0
        # spelled the writer's fourth argument 0.
        consts = {'rmp': 0x1111, 'indent': 0x2222}
        saved = {name: getattr(tool, name) for name in (
            'RMP_EXT', 'NONE_CAP', 'SER_ERR_WORDS', 'JSON_ERR',
            'ARG4')}
        try:
            for field, bad, call in (
                    ('RMP_EXT', b'xyz', lambda: tool.model_save(
                        tool.SAVE_A, tool.save_case(b'p', b'a.rmp'),
                        consts)),
                    ('NONE_CAP', 0, lambda: tool.model_save(
                        tool.SAVE_A,
                        tool.save_case(b'p', b'a.json', cap=1 << 63),
                        consts)),
                    ('SER_ERR_WORDS', (0, 0), lambda: tool.model_save(
                        tool.SAVE_A,
                        tool.save_case(b'p', b'a.rmp', fmt_err=1,
                                       cap=0),
                        consts)),
                    ('JSON_ERR', 0, lambda: tool.model_save(
                        tool.SAVE_A,
                        tool.save_case(b'p', b'a.json', fmt_err=1),
                        consts)),
                    ('ARG4', 0, lambda: tool.model_save(
                        tool.SAVE_A, tool.save_case(b'p', b'a.rmp'),
                        consts))):
                setattr(tool, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(tool, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(tool, name, value)
        got = tool.model_save(tool.SAVE_A,
                              tool.save_case(b'p', b'a.rmp'), consts)
        self.assertIn('ser_rmp', [row[0] for row in got[1]])
        self.assertEqual(got[1][-1], ('write', tool.BUF, 7,
                                      tool.PATH_ADDR, 1, 1583218692))
        got = tool.model_save(
            tool.SAVE_A, tool.save_case(b'p', b'a.json', cap=1 << 63),
            consts)
        self.assertEqual(got[2], tool.ERR_A_RET)
        self.assertEqual(got[1][-1][-1], tool.BUF)
        got = tool.model_save(
            tool.SAVE_A,
            tool.save_case(b'p', b'a.rmp', fmt_err=1, cap=0), consts)
        self.assertEqual(got[1][-1][-2:], (1610656426, 1610660795))
        self.assertEqual(got[2], tool.ERR_B_RET)

if __name__ == "__main__":
    unittest.main()
