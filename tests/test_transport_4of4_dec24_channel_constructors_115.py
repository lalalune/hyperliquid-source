"""Offline checks of RE-006-node115-transport-4of4-dec24-channel-constructors."""
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-channel-constructors'


def load_verify():
    spec = importlib.util.spec_from_file_location('channel_constructors_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def insn_diff(verify, left, right):
    """The same ndiff filter that difference_without() applies to two text_of() streams."""
    return [line for line in difflib.ndiff(verify.text_of(left), verify.text_of(right)) if line[0] in '+-']


class ChannelConstructors(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-channel-constructors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/app.rs', 'harness/heap.rs', 'harness/net.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py', 'without.json'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_no_llvm_option_and_no_edited_tokio(self):
        text = (PACKET / 'verify.py').read_text()
        self.assertNotIn('llvm-args', text)
        self.assertNotIn('.replace(', text)
        self.assertIn("VENDOR / 'tokio-1.53.1/src/lib.rs'", text)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)
        self.assertIn('11 constructors of the right size, each with 3 instructions in another place', run.stdout)

    def test_text_of_keeps_register_size_and_immediate(self):
        verify = load_verify()
        mov_rax = bytes.fromhex('488b0534120000')          # mov rax, qword ptr [rip + 0x1234]
        mov_edi = bytes.fromhex('8b3d34120000')             # mov edi, dword ptr [rip + 0x1234]
        cmp_five = bytes.fromhex('48833d3412000005')        # cmp qword ptr [rip + 0x1234], 5
        cmp_six = bytes.fromhex('48833d3412000006')         # cmp qword ptr [rip + 0x1234], 6
        lea_rdi = bytes.fromhex('488d3d34120000')           # lea rdi, [rip + 0x1234]
        lea_rsi = bytes.fromhex('488d3534120000')           # lea rsi, [rip + 0x1234]
        self.assertEqual(verify.text_of(mov_rax), ['mov rax, qword ptr [rip]'])
        self.assertEqual(verify.text_of(mov_edi), ['mov edi, dword ptr [rip]'])
        self.assertEqual(verify.text_of(cmp_five), ['cmp qword ptr [rip], 5'])
        self.assertEqual(verify.text_of(cmp_six), ['cmp qword ptr [rip], 6'])
        self.assertEqual(verify.text_of(lea_rdi), ['lea rdi, [rip]'])
        self.assertEqual(verify.text_of(lea_rsi), ['lea rsi, [rip]'])
        self.assertNotEqual(verify.text_of(mov_rax), verify.text_of(mov_edi))
        self.assertNotEqual(verify.text_of(cmp_five), verify.text_of(cmp_six))
        self.assertNotEqual(verify.text_of(lea_rdi), verify.text_of(lea_rsi))

    def test_text_of_masks_only_rip_displacement_and_direct_targets(self):
        verify = load_verify()
        mov_a = bytes.fromhex('488b0534120000')            # mov rax, qword ptr [rip + 0x1234]
        mov_b = bytes.fromhex('488b0578560000')            # mov rax, qword ptr [rip + 0x5678]
        mov_neg = bytes.fromhex('488b05f0ffffff')          # mov rax, qword ptr [rip - 0x10]
        store_neg = bytes.fromhex('488905f0ffffff')        # mov qword ptr [rip - 0x10], rax
        call_a = bytes.fromhex('e834120000')               # call 0x1239 at address 0
        call_b = bytes.fromhex('e878560000')               # call 0x567d at address 0
        jmp_a = bytes.fromhex('e934120000')
        je_a = bytes.fromhex('0f8434120000')
        jne_back = bytes.fromhex('75f0')
        call_rax = bytes.fromhex('ffd0')
        call_rip_a = bytes.fromhex('ff1534120000')         # call qword ptr [rip + 0x1234]
        call_rip_b = bytes.fromhex('ff1578560000')
        jmp_rip = bytes.fromhex('ff2534120000')
        self.assertEqual(verify.text_of(mov_a), verify.text_of(mov_b))
        self.assertEqual(verify.text_of(mov_neg), ['mov rax, qword ptr [rip]'])
        self.assertEqual(verify.text_of(store_neg), ['mov qword ptr [rip], rax'])
        self.assertEqual(verify.text_of(call_a), ['call <target>'])
        self.assertEqual(verify.text_of(call_a), verify.text_of(call_b))
        self.assertEqual(verify.text_of(jmp_a), ['jmp <target>'])
        self.assertEqual(verify.text_of(je_a), ['je <target>'])
        self.assertEqual(verify.text_of(jne_back), ['jne <target>'])
        self.assertEqual(verify.text_of(call_rax), ['call rax'])
        self.assertEqual(verify.text_of(call_rip_a), ['call qword ptr [rip]'])
        self.assertEqual(verify.text_of(call_rip_a), verify.text_of(call_rip_b))
        self.assertEqual(verify.text_of(jmp_rip), ['jmp qword ptr [rip]'])
        self.assertNotEqual(verify.text_of(call_a), verify.text_of(call_rax))
        self.assertNotEqual(verify.text_of(call_a), verify.text_of(call_rip_a))
        self.assertNotEqual(verify.text_of(jmp_a), verify.text_of(jmp_rip))

    def test_difference_without_lens_reports_operand_changes(self):
        verify = load_verify()
        mov_rax = bytes.fromhex('488b0534120000')
        mov_edi = bytes.fromhex('8b3d78560000')
        cmp_five = bytes.fromhex('48833d3412000005')
        cmp_six = bytes.fromhex('48833d7856000006')
        call_a = bytes.fromhex('e834120000')
        call_b = bytes.fromhex('e878560000')
        mov_same_other_disp = bytes.fromhex('488b0578560000')
        self.assertEqual(insn_diff(verify, mov_rax, mov_same_other_disp), [])
        self.assertEqual(insn_diff(verify, call_a, call_b), [])
        register_size = insn_diff(verify, mov_rax, mov_edi)
        immediate = insn_diff(verify, cmp_five, cmp_six)
        self.assertEqual(register_size, ['- mov rax, qword ptr [rip]', '+ mov edi, dword ptr [rip]'])
        self.assertEqual(immediate, ['- cmp qword ptr [rip], 5', '+ cmp qword ptr [rip], 6'])
        rows = json.loads((PACKET / 'without.json').read_text())
        verify.check_without(rows)
        first = next(iter(rows))
        hidden = {**rows, first: ['- mov rax, qword ptr [rip]', '+ mov edi, dword ptr [rip]',
                                  *rows[first][2:]]}
        with self.assertRaises(ValueError):
            verify.check_without(hidden)
        bare_call = {start: [line.replace('call qword ptr [rip]', 'call') for line in lines]
                     for start, lines in rows.items()}
        with self.assertRaises(ValueError):
            verify.check_without(bare_call)
        recorded = [line[2:] for line in rows[first] if line[0] == '+']
        self.assertEqual(recorded[0], 'mov edi, 8')
        self.assertTrue(recorded[1].startswith('mov esi, '))
        self.assertEqual(recorded[2], 'call qword ptr [rip]')


if __name__ == '__main__':
    unittest.main()
