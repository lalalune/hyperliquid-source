import tempfile
import unittest
from pathlib import Path

from tools.action_wire_variant_methods_115 import DIGEST, TARGET, check_arm_classes, generate, load
import tools.action_wire_variant_methods_115 as tool


class VariantMethods115Tests(unittest.TestCase):
    def test_inventory_is_digest_bound_and_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate(TARGET, Path(tmp))
            self.assertEqual(result['binary_sha256'], DIGEST)
            self.assertEqual(result['entries'], 92)
            self.assertEqual(result['unique_targets'], 92)
            self.assertEqual(result['indirect_call_arms'], 20)
            self.assertEqual(result['zero_byte_local_prefix_arms'], 72)
            self.assertEqual(result['other_prefix_arms'], 0)
            lines = (Path(tmp) / 'arms.tsv').read_text().splitlines()
            self.assertEqual(len(lines), 93)

    def test_wrong_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'wrong.bin'
            path.write_bytes(TARGET.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'wrong node #115 digest'):
                load(path)


def _rows(calls, zero, other=0):
    kinds = ['indirect-call'] * calls + ['zero-byte-local-prefix'] * zero + ['other-prefix'] * other
    rows = [[i, hex(0x86 + i), hex(0x36c3180 + 16 * i), kind, '00' * 12, '', '', ''] for i, kind in enumerate(kinds)]
    for i in range(calls):
        rows[i][6:] = [hex(0x1000 + 8*i), hex(0x2000 + 16*i)]
    return rows


class ArmClassCountTests(unittest.TestCase):
    """Artifact-free: arm classes are counted per arm, not per distinct GOT slot."""

    def test_recorded_classes_pass(self):
        self.assertEqual(check_arm_classes(_rows(20, 72)), (20, 72, 0))

    def test_duplicate_call_slots_and_targets_are_rejected(self):
        for columns in ((6,), (7,), (6, 7)):
            with self.subTest(columns=columns):
                rows = _rows(20, 72)
                for column in columns:
                    rows[1][column] = rows[0][column]
                with self.assertRaisesRegex(ValueError, 'unexpected distinct call'):
                    check_arm_classes(rows)

    def test_extra_call_arm_is_rejected(self):
        # 21 indirect-call arms (e.g. two arms sharing one GOT slot) must not
        # pass as the recorded 20.
        with self.assertRaisesRegex(ValueError, '21 calls / 71 zero-byte / 0 other'):
            rows = _rows(21, 71)
            rows[20][6:] = rows[0][6:]
            check_arm_classes(rows)

    def test_other_prefix_arm_is_rejected(self):
        with self.assertRaisesRegex(ValueError, '20 calls / 71 zero-byte / 1 other'):
            check_arm_classes(_rows(20, 71, 1))

    def test_missing_call_arm_is_rejected(self):
        with self.assertRaisesRegex(ValueError, '19 calls / 73 zero-byte / 0 other'):
            check_arm_classes(_rows(19, 73))


class ExactRowShapeTests(unittest.TestCase):
    """Rows are the exact list-of-lists generate() builds; spellings that
    merely compare equal (subclasses, bool index, empty call slot) must
    not pass as the recorded 20/72/0 inventory."""

    def test_exact_rows_pass(self):
        self.assertEqual(check_arm_classes(_rows(20, 72)), (20, 72, 0))

    def test_spelled_rows_are_rejected(self):
        class Text(str):
            pass

        class Rows(list):
            pass

        def spelled(mutate):
            rows = _rows(20, 72)
            mutate(rows)
            return rows

        cases = [
            Rows(_rows(20, 72)),
            spelled(lambda r: r.__setitem__(0, tuple(r[0]))),
            spelled(lambda r: r[0].__setitem__(0, True)),
            spelled(lambda r: r[0].__setitem__(3, Text('indirect-call'))),
            spelled(lambda r: r[0].__setitem__(6, Text(r[0][6]))),
            spelled(lambda r: r[0].__setitem__(6, '')),
            spelled(lambda r: r[0].__setitem__(7, '')),
            spelled(lambda r: r[0].pop()),
        ]
        for rows in cases:
            with self.assertRaisesRegex(ValueError, 'exact'):
                check_arm_classes(rows)

    def test_index_tag_and_call_field_placement_are_exact(self):
        # Class counts alone do not spell the inventory: every row
        # claiming index 0, a bogus tag, an unknown class, or a
        # zero-byte arm carrying call fields must refuse.
        def spelled(mutate):
            rows = _rows(20, 72)
            mutate(rows)
            return rows

        cases = [
            spelled(lambda r: [row.__setitem__(0, 0) for row in r]),
            spelled(lambda r: r[5].__setitem__(1, '0x999')),
            spelled(lambda r: r[5].__setitem__(0, 6)),
            spelled(lambda r: r[30].__setitem__(3, 'mystery-prefix')),
            spelled(lambda r: r[30].__setitem__(6, '0x1000')),
            spelled(lambda r: r[30].__setitem__(5, '0x36c4000')),
            _rows(20, 72)[:-1],
        ]
        for rows in cases:
            with self.assertRaisesRegex(ValueError, 'exact'):
                check_arm_classes(rows)

    def test_target_va_and_prefix_are_exact(self):
        # The 92 table targets are distinct VAs inside the
        # dispatcher extent in canonical hex, each with its
        # 12-byte prefix: duplicate, outside, or non-canonical
        # targets and empty/non-hex prefixes must refuse.
        def spelled(mutate):
            rows = _rows(20, 72)
            mutate(rows)
            return rows

        cases = [
            spelled(lambda r: r[1].__setitem__(2, r[0][2])),
            spelled(lambda r: r[1].__setitem__(2, '0xdead0000')),
            spelled(lambda r: r[1].__setitem__(2, '0X36C3190')),
            spelled(lambda r: r[1].__setitem__(2, 'not-a-va')),
            spelled(lambda r: r[1].__setitem__(4, '')),
            spelled(lambda r: r[1].__setitem__(4, 'zz' * 12)),
            spelled(lambda r: r[1].__setitem__(4, 'AB' * 12)),
        ]
        for rows in cases:
            with self.assertRaisesRegex(ValueError, 'exact'):
                check_arm_classes(rows)



class PinnedConstants2345Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2345(self):
        # DIGEST rebound spelled the load check against
        # another binary; START=0 / END widened the extent
        # the recorded rows verified against; TAG_BASE=0 /
        # COUNT=91 spelled the arm shape another tag/count;
        # TABLE=0 read the jump table at 0; DEFAULT=0
        # spelled the summary default index 0x0.
        rows = _rows(20, 72)
        saved = {name: getattr(tool, name) for name in (
            'DIGEST', 'START', 'END', 'TAG_BASE', 'COUNT',
            'TABLE', 'DEFAULT')}
        try:
            for field, bad, call in (
                    ('DIGEST', '0' * 64, lambda: load(TARGET)),
                    ('START', 0, lambda: check_arm_classes(rows)),
                    ('END', 1 << 62, lambda: check_arm_classes(rows)),
                    ('TAG_BASE', 0, lambda: check_arm_classes(rows)),
                    ('COUNT', 91, lambda: check_arm_classes(rows)),
                    ('TABLE', 0,
                     lambda: generate(TARGET, Path('/tmp'))),
                    ('DEFAULT', 0,
                     lambda: generate(TARGET, Path('/tmp')))):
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
        self.assertEqual(check_arm_classes(rows), (20, 72, 0))

if __name__ == '__main__':
    unittest.main()
