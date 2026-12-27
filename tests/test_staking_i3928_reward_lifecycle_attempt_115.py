"""RE-008 #3928: static side and controls of the 0x422abf0 and 0x3c3d480 identity attempts (no compiler)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-reward-lifecycle-identity-attempt'
SPEC = importlib.util.spec_from_file_location('reward_lifecycle_attempt', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class RewardLifecycleAttempt(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-reward-lifecycle-identity-attempt/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'base/l1_map/entry.rs', 'base/l1_map/mod.rs', 'base/lib.rs', 'env.rs', 'lifecycle.rs', 'lifecycle_bodies.rs', 'offline.log', 'records.json', 'reward.rs', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_near_misses_are_recorded_as_such(self):
        bodies = json.loads((PACKET / 'records.json').read_text())['bodies']
        self.assertEqual(set(bodies), set(v.CASES))
        for name, r in bodies.items():
            self.assertLess(r['equal_instructions_registers_and_slots_blanked'], r['target_instructions'], name)
            self.assertNotEqual(r['compiled_bytes'], r['target_bytes'], name)

    def test_comparison_sees_opcode_and_operand_changes(self):
        self.assertEqual(v.blank('movq %rbx, 0x10(%rsp)'), v.blank('movq %rax, 0x88(%rsp)'))
        self.assertNotEqual(v.blank('movl %ebx, 0x10(%rsp)'), v.blank('movw %bx, 0x10(%rsp)'))
        self.assertNotEqual(v.blank('cmpq $0x3, %r12'), v.blank('cmpq $0x2, %r12'))
        self.assertNotEqual(v.blank('movq 0x10(%rbx), %rax'), v.blank('movq 0x18(%rbx), %rax'))


if __name__ == '__main__':
    unittest.main()
