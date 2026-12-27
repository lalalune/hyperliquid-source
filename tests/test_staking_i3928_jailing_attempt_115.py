"""RE-008 #3928: static side and controls of the 0x3c3c260 identity attempt (no compiler)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-jailing-action-identity-attempt'
SPEC = importlib.util.spec_from_file_location('jailing_attempt', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class JailingAttempt(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-jailing-action-identity-attempt/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'base/l1_map.rs', 'base/lib.rs', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_near_miss_is_recorded_as_such(self):
        r = json.loads((PACKET / 'records.json').read_text())
        self.assertLess(r['equal_instructions_registers_and_slots_blanked'], r['target_instructions'])
        self.assertTrue(r['call_sequence_equal'])

    def test_comparison_sees_opcode_and_operand_changes(self):
        a = ['movq %rax, 0x88(%rsp)', 'cmpq $0x2, %r12']
        self.assertEqual(v.blank('movq %rbx, 0x10(%rsp)'), v.blank(a[0]))
        self.assertNotEqual(v.blank('movl %ebx, 0x10(%rsp)'), v.blank(a[0]))
        self.assertNotEqual(v.blank('cmpq $0x3, %r12'), v.blank(a[1]))
        self.assertNotEqual(v.blank('movq 0x10(%rbx), %rax'), v.blank('movq 0x18(%rbx), %rax'))


if __name__ == '__main__':
    unittest.main()
