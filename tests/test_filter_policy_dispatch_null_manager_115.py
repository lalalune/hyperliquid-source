"""A matched factory record with a null manager is not a lookup hit.

research/work-items/RE-001-filter-policy-dispatch-115/
fn-6136650.objdump.txt. The first entry that matches in a library ends
that library's walk, but the record is only cloned when its manager
(+0x20 of the entry) is non-null, and the lookup only returns when the
cloned manager is non-null. Otherwise it steps back one library:

    613678b: mov 0x20(%rbx),%rax
    613678f: test %rax,%rax
    6136792: je 61367b8
    61367c0: mov 0x50(%rsp),%rax
    61367c5: test %rax,%rax
    61367c8: jne 61369c8
    61367d2: sub $0x10,%r15

After the last library it tries the parent registry (61367ed). The
dispatch 0x6136b40 reports a null manager as a miss (6136b88:
cmpq $0x0,0x70(%rsp); je 6136f68).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from filter_policy_dispatch_115 import (  # noqa: E402
    K_NOT_SUPPORTED,
    K_OK,
    TYPE_FILTER_POLICY,
    FactoryEntry,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    dispatch,
    lookup,
)

NAME = "FilterPolicy"
MANAGER = 0x1000
EMPTY_INVOKER = 0x2000
LIVE_INVOKER = 0x3000


def _library(*records):
    library = ObjectLibrary("test")
    library.entries[TYPE_FILTER_POLICY] = [
        FactoryEntry(NAME, [], invoker, manager)
        for manager, invoker in records]
    return library


def _registry(*libraries, parent=None):
    registry = ObjectRegistry(parent)
    for library in libraries:
        registry.add_library(library)
    return registry


EMPTY = (0, EMPTY_INVOKER)
LIVE = (MANAGER, LIVE_INVOKER)


class NullManager(unittest.TestCase):
    def test_only_match_is_a_miss(self):
        self.assertIsNone(lookup(_registry(_library(EMPTY)), NAME))

    def test_walk_continues_with_the_previous_library(self):
        # Libraries are walked from the back.
        record = lookup(_registry(_library(LIVE), _library(EMPTY)), NAME)
        self.assertIsNotNone(record)
        self.assertEqual((record.manager, record.invoker), LIVE)

    def test_walk_continues_with_the_parent(self):
        parent = _registry(_library(LIVE))
        record = lookup(_registry(_library(EMPTY), parent=parent), NAME)
        self.assertIsNotNone(record)
        self.assertEqual((record.manager, record.invoker), LIVE)

    def test_later_entries_of_the_same_library_are_not_tried(self):
        # 0x613676d leaves the entry loop on the first match.
        self.assertIsNone(lookup(_registry(_library(EMPTY, LIVE)), NAME))

    def test_live_first_match_still_wins(self):
        record = lookup(_registry(_library(LIVE, EMPTY)), NAME)
        self.assertEqual((record.manager, record.invoker), LIVE)

    def test_dispatch_reports_a_miss_without_calling_the_invoker(self):
        calls = []

        def invoker(record, name, raw_slot, message_slot):
            calls.append(record.invoker)
            raw_slot[0] = object()
            return raw_slot[0]

        invokers = {EMPTY_INVOKER: invoker, LIVE_INVOKER: invoker}
        slot = SharedSlot()
        status, _ = dispatch(_registry(_library(EMPTY)), NAME, slot, invokers)
        self.assertEqual(status.code, K_NOT_SUPPORTED)
        self.assertEqual(status.message,
                         "Could not load FilterPolicy: FilterPolicy")
        self.assertEqual(calls, [])
        self.assertIsNone(slot.object)

        status, _ = dispatch(_registry(_library(LIVE), _library(EMPTY)),
                             NAME, slot, invokers)
        self.assertEqual(status.code, K_OK)
        self.assertEqual(calls, [LIVE_INVOKER])


if __name__ == "__main__":
    unittest.main()
