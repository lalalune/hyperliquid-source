import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-poll-unwind'
spec = importlib.util.spec_from_file_location('elf_poll_unwind', PACKET / 'replay.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class PollUnwind(unittest.TestCase):
    def test_complete_replay(self):
        actual = audit.replay()
        self.assertEqual(json.loads(json.dumps(actual, sort_keys=True)), json.loads((PACKET/'records.json').read_text()))
        t = actual['totals']
        self.assertEqual(t['calls'], sum(t[k] for k in ('absent', 'no_pad', 'action', 'cleanup')))
        self.assertEqual(t['calls'], sum(t[k] for k in ('resolved_fde', 'resume', 'memcpy',
                                                        'memcmp', 'close', 'unresolved')))
        self.assertEqual(t['unresolved'], 20)
        for va, timer in actual['timers'].items():
            inner = va == '0x5a2f760'
            self.assertEqual(timer['first_difference'], 0x2d9 if inner else 0x373)
            self.assertEqual(timer['paths']['0x2e2' if inner else '0x37c'][0][1], 'jump')
            self.assertEqual(timer['paths']['0x2e2' if inner else '0x37c'][-1][-1], audit.RESUME)

    def test_site_boundaries(self):
        code = audit.disassemble(bytes.fromhex('e80000000090c3'), 0)
        self.assertEqual(audit.sites_for(code, 7, [(0, 5, 5, 0, ())]), {0: (5, 0, [])})
        for row in [(1, 4, 5), (0, 4, 5), (0, 5, 2), (0, 5, 7), (0, 8, 5)]:
            with self.assertRaises(ValueError):
                audit.sites_for(code, 7, [(*row, 0, ())])

    def test_loop_and_bad_jump(self):
        for body in ('90ebfe', '90ebff', '90eb00'):
            with self.assertRaisesRegex(ValueError, 'cleanup flow'):
                audit.trace(audit.disassemble(bytes.fromhex(body), 0), 1, {})

    def test_branch_bypassing_got_load(self):
        # A second path overwrites the preserved register before the call.
        code = audit.disassemble(bytes.fromhex('488b2d01000000740231edffd5'), 0)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            audit.register_source(code, audit.predecessors(code), 11)

    def test_corrupt_poll_and_relocation(self):
        p = PACKET.parent/'RE-012-node115-listen-bind'
        record = next(w for w in json.loads((p/'records.json').read_text())['supporting']
                      if w['start'] == 0x2a90a50)
        start = record['source_offset']
        src = bytes.fromhex((p/'rebuilt.hex').read_text())[start:start+record['source_size']]
        target = bytes.fromhex(record['target'])
        rel = record['relocations']
        with self.assertRaisesRegex(ValueError, 'pre-pad drift'):
            audit.compare_poll(src, b'\x53'+target[1:], rel, 0x366)
        with self.assertRaisesRegex(ValueError, 'invalid relocation'):
            audit.compare_poll(src, target, [dict(rel[0], offset=0), *rel[1:]], 0x366)
