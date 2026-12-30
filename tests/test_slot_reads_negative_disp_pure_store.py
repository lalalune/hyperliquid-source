"""Slot-read censuses must not count negative-displacement accesses or
pure stores (setcc/pop) into a stack slot as reads of that slot.

The six search packets share the same textual census: a substring test
for ``0x<slot>(%rsp)`` plus a mov-only store exclusion.  A substring
test also matches ``-0x<slot>(%rsp)`` (a different slot below rsp),
and a setcc/pop writing the slot is a pure store, not a read.
Read-modify-write forms (add/inc/xchg) do read the slot and stay.
"""
import sys
import types
import unittest
from pathlib import Path

# Stub sibling tool modules: the census helpers under test are pure
# text functions and must not need the pinned #115 binary.
for _name, _attrs in {
    'artifacts': {'ROOT': Path('/tmp')},
    'elf_index': {'sections': lambda data: []},
    'fde_extents': {'fde_extents': lambda data: (None, [], [])},
    'foundation_millis': {'decode_export': lambda *a, **k: None},
}.items():
    _mod = types.ModuleType(_name)
    for _k, _v in _attrs.items():
        setattr(_mod, _k, _v)
    sys.modules.setdefault(_name, _mod)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import cursor_search_static
import remaining_members_static
import runnerup_search_static
import sibling_search_static
import u32_twin_search_static
import variant_cursor_static

ROWS = {
    0x1000: (b'', 'mov 0x20(%rsp),%rax'),        # read: keep
    0x1008: (b'', 'cmpq $0x0,0x20(%rsp)'),       # read: keep
    0x1010: (b'', 'addq $0x1,0x20(%rsp)'),       # RMW reads: keep
    0x1018: (b'', 'mov -0x20(%rsp),%rax'),       # other slot: drop
    0x1020: (b'', 'mov %rax,-0x20(%rsp)'),       # other slot: drop
    0x1028: (b'', 'mov %rax,0x20(%rsp)'),        # mov store: drop
    0x1030: (b'', 'sete 0x20(%rsp)'),            # setcc store: drop
    0x1038: (b'', 'setne 0x20(%rsp)'),           # setcc store: drop
    0x1040: (b'', 'popq 0x20(%rsp)'),            # pop store: drop
    0x1048: (b'', 'lea 0x20(%rsp),%rax'),        # address only: drop
}
EXPECTED = [0x1000, 0x1008, 0x1010]


class SlotReadsTests(unittest.TestCase):
    def test_row_censuses(self):
        for mod in (runnerup_search_static, sibling_search_static,
                    u32_twin_search_static, remaining_members_static):
            with self.subTest(module=mod.__name__):
                self.assertEqual(mod._slot_reads(ROWS, 0x20), EXPECTED)

    def test_variant_cursor(self):
        texts = {addr: text for addr, (_raw, text) in ROWS.items()}
        result = variant_cursor_static.slot_reads_for(texts, 0x20)
        self.assertEqual(result[0x20], EXPECTED)

    def test_cursor_search(self):
        # slot_reads() walks SLOT_CENSUS via caller_decode; pin one
        # synthetic caller/slot through the same code path.
        spec = next(iter(cursor_search_static.SLOT_CENSUS.values()))
        slot = next(iter(spec['slots']))
        rows = {addr: (raw, text.replace('0x20', f'{slot:#x}'))
                for addr, (raw, text) in ROWS.items()}
        texts = {addr: text for addr, (_raw, text) in rows.items()}
        saved = cursor_search_static.SLOT_CENSUS
        try:
            cursor_search_static.SLOT_CENSUS = {
                'synthetic': {'fde_start': 0x1000,
                              'slots': {slot: EXPECTED}}}
            report = cursor_search_static.slot_reads(
                b'', lambda _start: (rows, texts))
        finally:
            cursor_search_static.SLOT_CENSUS = saved
        self.assertEqual(report['synthetic'][f'{slot:#x}'],
                         [f'{addr:#x}' for addr in EXPECTED])


if __name__ == '__main__':
    unittest.main()
