import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import dex_registry_container_writers_115 as tool  # noqa: E402
import fde_extents  # noqa: E402

FOLDER = ROOT / 'research/work-items/dex-registry-container-writers-115'


class Fixture:
    data = None
    image = None
    by_start = None


def load_fixture():
    cls = Fixture
    if cls.data is None:
        cls.data = tool.TARGET.read_bytes()
        cls.image = tool.Image(cls.data)
        _, recs, _ = fde_extents.fde_extents(cls.data)
        cls.by_start = dict((r['start'], r) for r in recs)
        tool.derive_copies(cls.image, cls.by_start)
    return cls


def sample(kind, count, step=1):
    out = []
    for n, row in enumerate(tool.gen_cases()):
        if row[1] == kind and n % step == 0:
            out.append(row)
            if len(out) >= count:
                break
    return out


class ContainerWriterTests(unittest.TestCase):
    def setUp(self):
        self.fx = load_fixture()

    def check_rows(self, rows, bad=None):
        cover = set()
        for fam, kind, ci, case in rows:
            got, exp, _ = tool.run_any(self.fx.image, cover, fam, kind, ci, case, bad)
            self.assertIsNone(tool.compare(kind, got, exp), (fam, kind, ci, case))

    def test_every_body_decodes_to_its_unwind_extent(self):
        total = 0
        for cp in tool.COPIES:
            for key in tool.BODY_KEYS:
                ent = cp[key]
                rows = tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'])
                self.assertGreater(len(rows), 20)
                total += len(rows)
        self.assertEqual(total, 3244)

    def test_stage_roles_follow_call_order(self):
        keys = [(c['key'], c['val'], c['end']) for c in tool.COPIES]
        self.assertEqual(keys[0], (0x2296160, 0x2296fa0, 0x22999e0))
        self.assertEqual(keys[2][0], 0x53206b0)
        for c in tool.COPIES:
            self.assertEqual(tool.calls_in_order(self.fx.image, self.fx.by_start, c['wrap']), [c['seq']])

    def test_map_loop_matches_reconstruction(self):
        self.check_rows(sample('map', 150, 7))

    def test_sequence_loop_matches_reconstruction(self):
        self.check_rows(sample('seq', 120, 7))

    def test_header_and_finish_match_reconstruction(self):
        self.check_rows(sample('header', 120, 3) + sample('finish', 60, 3))

    def test_wrapper_matches_reconstruction(self):
        self.check_rows(sample('wrapper', 120, 5))

    def test_header_marker_table(self):
        vec = tool.Vec(64, b'')
        log = []
        for n, expect in ((0, b'\x90'), (15, b'\x9f'), (16, b'\xdc\x00\x10'), (0xffff, b'\xdc\xff\xff'),
                          (0x10000, b'\xdd\x00\x01\x00\x00')):
            vec = tool.Vec(64, b'')
            tool.m_header(vec, n, log)
            self.assertEqual(bytes(vec.buf), expect)

    def test_reserve_growth_rule(self):
        self.assertEqual(tool.bsl_reserve(0, 0, 1), 8)
        self.assertEqual(tool.bsl_reserve(8, 8, 1), 16)
        self.assertEqual(tool.bsl_reserve(8, 8, 40), 48)

    def test_wrong_reconstructions_are_caught(self):
        subset = tool.control_cases()
        for name in ('hdr_endian', 'flag_skip', 'tree_reverse', 'count_plus1', 'reserve_nodouble'):
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), subset, None, name), name)

    def test_byte_corruptions_are_caught(self):
        subset = tool.control_cases()
        for name, ci, key, mn, pred, from_end, new in tool.BYTE_CONTROLS[:4] + tool.BYTE_CONTROLS[11:14]:
            patch = tool.find_patch(self.fx.image, self.fx.by_start, tool.COPIES[ci], key, mn, pred, from_end, new)
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), subset, patch), name)

    def test_unmodified_bytes_pass_the_control_runner(self):
        self.assertIsNone(tool.run_control(self.fx.image, set(), tool.control_cases()[:120], None, None))

    def test_out_of_range_inputs_are_refused(self):
        with self.assertRaises(tool.Reject):
            tool.check_input(b'not the capture')
        with self.assertRaises(tool.Reject):
            self.fx.image.read(1, 4)
        ent = tool.COPIES[1]['head']
        with self.assertRaises(tool.Reject):
            tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'] - 2)

    def test_committed_evidence_is_consistent(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        measure = json.loads((FOLDER / 'measure.json').read_text())
        self.assertEqual(summary['mismatches'], 0)
        self.assertEqual(summary['cases'], measure['cases'])
        self.assertGreaterEqual(measure['cases'], 10000)
        self.assertGreaterEqual(measure['negative_controls'], 30)
        self.assertEqual(measure['negative_detected'], measure['negative_controls'])
        self.assertEqual(sum(summary['case_families'].values()), summary['cases'])
        rows = (FOLDER / 'functions.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), 33)
        self.assertEqual(sum(int(r.split('\t')[5]) for r in rows), summary['instructions'])

    def test_unexecuted_rows_are_listed_not_hidden(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        rows = (FOLDER / 'unexecuted.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), summary['unexecuted_instructions'])


class HardcodedCopiesTests(unittest.TestCase):
    """The hardcoded COPIES table must agree with the committed stage-roles evidence.

    `derive_copies` overwrites key/val/end from the binary at fixture load, so a
    swap in the hardcoded table is invisible whenever the binary is present.
    This test pins the table itself to stage-roles.tsv and needs no binary.
    """

    def test_hardcoded_copies_match_stage_roles(self):
        roles = {}
        for line in (FOLDER / 'stage-roles.tsv').read_text().splitlines()[1:]:
            copy, stage, entry, _derivation = line.split('\t')
            roles[(int(copy), stage)] = int(entry, 16)
        self.assertEqual(len(roles), 12)
        for cp in tool.COPIES:
            for stage in ('key', 'val', 'end', 'elem'):
                self.assertEqual(cp[stage], roles[(cp['copy'], stage)],
                                 (cp['copy'], stage))



class HeaderCountWidthTests(unittest.TestCase):
    """m_header's count is a native u32; wider/non-exact counts must refuse
    rather than mask into a truncated msgpack header.  Needs no binary."""

    def test_out_of_width_counts_refused_without_writing(self):
        class Count(int):
            pass

        for n in (True, Count(3), -1, 1 << 32, (1 << 32) + 5, 1 << 64, 3.0, '3', None):
            vec, log = tool.Vec(64, b''), []
            with self.assertRaises(tool.Reject, msg=repr(n)):
                tool.m_header(vec, n, log)
            self.assertEqual(bytes(vec.buf), b'', repr(n))
            self.assertEqual(log, [], repr(n))

    def test_u32_boundary_counts_still_write(self):
        for n, expect in ((0, b'\x90'), (15, b'\x9f'), (16, b'\xdc\x00\x10'),
                          (0xffff, b'\xdc\xff\xff'), (0x10000, b'\xdd\x00\x01\x00\x00'),
                          (0xffffffff, b'\xdd\xff\xff\xff\xff')):
            vec, log = tool.Vec(64, b''), []
            tool.m_header(vec, n, log)
            self.assertEqual(bytes(vec.buf), expect, hex(n))


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('MASK', lambda: tool.Rng(1)), ('HEAP_BASE', lambda: tool.Machine(None, set(), {}, {}, set())), ('NICHE', lambda: tool.state_tuple((0, 0, 0), 0)), ('COPIES', lambda: tool.derive_copies(None, {})), ('hashlib', lambda: tool.check_input(b'')), ('json', lambda: tool.build(b'', None))]
        for field, call in cases:
            saved = getattr(tool, field)
            delattr(tool, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(tool, field, saved)


class PinnedConstants2245Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2245(self):
        # MASK=255 truncated the Rng seed state to 22; NICHE=0
        # spelled the pending state word 0; SEQ_ELEM=1 spelled
        # the wrapper end 102 instead of 164; MAP_ELEM=32
        # counted 1 map entry in a 32-byte span instead of 2
        # (header 0x91); OK_WORD=0 spelled the loop result 0;
        # HEAP_BASE/STACK_TOP/CLOBBER rebound moved the heap,
        # the stack-garbage window and the stub clobber word.
        def clobbered():
            machine = tool.Machine(None, set(), {}, {}, set())
            machine.call_stub(lambda m, a: None)
            return machine.regs[0]
        def map_buf():
            vec = tool.Vec(64, b'')
            tool.m_loop('map', (2, 0, 32, 0, 0, 0, 0, 0, 0), vec,
                        (0, 0, 0), [(1, 2), (3, 4)], None, None)
            return bytes(vec.buf)
        saved = {name: getattr(tool, name) for name in (
            'MASK', 'NICHE', 'SEQ_ELEM', 'MAP_ELEM', 'OK_WORD',
            'HEAP_BASE', 'STACK_TOP', 'CLOBBER')}
        try:
            for field, bad, call in (
                    ('MASK', 255, lambda: tool.Rng(1)),
                    ('NICHE', 0,
                     lambda: tool.state_tuple((0, 0, 0), 7)),
                    ('SEQ_ELEM', 1,
                     lambda: tool.m_wrapper((10, 100, 0, 2))),
                    ('MAP_ELEM', 32, map_buf),
                    ('OK_WORD', 0, lambda: tool.m_loop(
                        'seq', (0,) * 9, tool.Vec(64, b''),
                        (0, 0, 0), [], None, None)),
                    ('HEAP_BASE', 0, lambda: tool.Machine(
                        None, set(), {}, {}, set())),
                    ('STACK_TOP', 0x1000, lambda: tool.Machine(
                        None, set(), {}, {}, set())),
                    ('CLOBBER', 0, clobbered)):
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
        self.assertEqual(tool.state_tuple((0, 0, 0), 7)[0],
                         9223372036854775808)
        self.assertEqual(tool.m_wrapper((10, 100, 0, 2))[2], 164)
        self.assertEqual(map_buf(), b'\x92\x92\x92')
        self.assertEqual(tool.m_loop(
            'seq', (0,) * 9, tool.Vec(64, b''), (0, 0, 0), [],
            None, None)[0], (9223372036854775812, None, None))

        self.assertEqual(tool.Rng(1).s, 0x9E3779B97F4A7C16)
        machine = tool.Machine(None, set(), {}, {}, set())
        self.assertEqual(machine.heap, 805306368)
        self.assertEqual(max(machine.mem), 2130706432 - 1)
        machine.call_stub(lambda m, a: None)
        self.assertEqual(machine.regs[0], 6655295901103053916)

if __name__ == '__main__':
    unittest.main()
