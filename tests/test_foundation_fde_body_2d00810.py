'''Tests for the RE-001 node #115 FDE body checker at 0x2d00810..0x2d009ef.'''
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, 'tools', 'foundation_fde_body_2d00810.py')
PACKET = os.path.join(ROOT, 'research', 'work-items', 'RE-001-node115-fde-body-2d00810')
EVIDENCE = os.path.join(PACKET, 'evidence.json')


class FdeBodyCheckerTest(unittest.TestCase):
    def run_checker(self, env=None):
        return subprocess.run(
            [sys.executable, '-B', CHECKER],
            capture_output=True,
            text=True,
            cwd=ROOT,
            env=env,
        )

    def corrupt_and_run(self, mutate):
        with tempfile.TemporaryDirectory() as temp_dir:
            with open(EVIDENCE, 'r', encoding='utf-8') as handle:
                data = json.load(handle)
            mutate(data)
            target = os.path.join(temp_dir, 'evidence.json')
            with open(target, 'w', encoding='utf-8') as handle:
                json.dump(data, handle)
            env = dict(os.environ)
            env['FDE_BODY_PACKET_DIR'] = temp_dir
            proc = self.run_checker(env=env)
        return proc

    def test_checker_passes_when_packet_present(self):
        if not os.path.isfile(EVIDENCE):
            self.skipTest('packet evidence not yet written')
        proc = self.run_checker()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('ok: window 0x2d00810..0x2d009ef', proc.stdout)
        self.assertIn('ok: call edge 0x2d00849 -> 0x2a21c70', proc.stdout)

    def test_checker_rejects_corrupted_start_with_specific_diagnostic(self):
        if not os.path.isfile(EVIDENCE):
            self.skipTest('packet evidence not yet written')

        def mutate(data):
            data['window']['start'] = '0x2d00811'

        proc = self.corrupt_and_run(mutate)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn('FAIL: evidence window start mismatch', proc.stderr)

    def test_checker_rejects_corrupted_call_displacement_decimal(self):
        if not os.path.isfile(EVIDENCE):
            self.skipTest('packet evidence not yet written')

        def mutate(data):
            data['call_edge']['displacement_decimal'] = -3009503

        proc = self.corrupt_and_run(mutate)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn('FAIL: evidence call_edge displacement_decimal mismatch', proc.stderr)

    def test_checker_rejects_corrupted_call_target_va(self):
        if not os.path.isfile(EVIDENCE):
            self.skipTest('packet evidence not yet written')

        def mutate(data):
            data['call_edge']['target_va'] = '0x2cd2990'

        proc = self.corrupt_and_run(mutate)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn('FAIL: evidence call_edge target_va mismatch', proc.stderr)

    def test_checker_rejects_corrupted_call_instruction_bytes(self):
        if not os.path.isfile(EVIDENCE):
            self.skipTest('packet evidence not yet written')

        def mutate(data):
            data['call_edge']['instruction_bytes'] = 'e8 22 14 d2 fe'

        proc = self.corrupt_and_run(mutate)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn('FAIL: evidence call_edge instruction_bytes mismatch', proc.stderr)



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("foundation_fde_body_2d00810", _Path(__file__).resolve().parents[1] / "tools" / "foundation_fde_body_2d00810.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        self.assertEqual(TOOL_MOD.fail("checked fact"), 1)


class CheckEvidenceExactTypeTests(_ut.TestCase):
    def _valid(self):
        m = TOOL_MOD
        edge = dict(m.EDGE_FIELDS)
        edge.update({
            "derivation": "0x%x + (%s) = 0x%x" % (
                m.CALL_NEXT_VA, m.CALL_DISP_SIGNED_STR, m.CALL_TARGET_VA),
            "callee_label": m.CALL_CALLEE_LABEL,
            "caller_ownership": "recorded",
        })
        return {
            "task": "RE-001", "question": "q",
            "target": "artifacts/node/115/hl-node",
            "target_sha256": m.PINNED_SHA256,
            "target_size_bytes": m.TARGET_SIZE,
            "window": {"start": "0x%x" % m.WINDOW_START,
                       "end": "0x%x" % m.WINDOW_END,
                       "size_bytes": m.WINDOW_SIZE,
                       "file_offset": "0x%x" % m.FILE_OFFSET,
                       "body_sha256": m.BODY_SHA256, "covered": False},
            "fde_record": m.FDE_RECORD,
            "text_section": {"va": "0x%x" % m.TEXT_VA,
                             "file_offset": "0x%x" % m.TEXT_OFF,
                             "size": "0x%x" % m.TEXT_SIZE},
            "objdump_line_count": m.OBJDUMP_LINE_COUNT,
            "call_edge": edge, "selection_rule": "s", "ownership": "o",
            "re_derived_by_checker": list(m._RE_DERIVED),
            "recorded_not_re_derived": list(m._RECORDED_NOT_RE_DERIVED),
            "limits": "l",
        }

    def test_exact_evidence_passes(self):
        self.assertEqual(TOOL_MOD.check_evidence(self._valid()), 0)

    def test_subclass_containers_and_strings_refused(self):
        class DictSub(dict):
            pass

        class StrSub(str):
            pass

        class ListSub(list):
            pass

        cases = []
        data = self._valid(); cases.append(DictSub(data))
        data = self._valid(); data["window"] = DictSub(data["window"]); cases.append(data)
        data = self._valid(); data["question"] = StrSub("q"); cases.append(data)
        data = self._valid(); data["task"] = StrSub("RE-001"); cases.append(data)
        data = self._valid()
        data["re_derived_by_checker"] = ListSub(data["re_derived_by_checker"])
        cases.append(data)
        data = self._valid()
        data["re_derived_by_checker"] = [StrSub(x) for x in data["re_derived_by_checker"]]
        cases.append(data)
        for case in cases:
            self.assertEqual(TOOL_MOD.check_evidence(case), 1)

if __name__ == '__main__':
    unittest.main()
