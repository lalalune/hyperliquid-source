"""A null factory return keeps the factory's message and cleans up.

research/work-items/RE-001-registry-factory-dispatch-115/
fn-5ff9fe0.objdump.txt. The creator gets a std::string as its 4th
argument, and its size picks the first half of the status message:

    5ffa08a: call *0x78(%rsp)
    5ffa08e: test %rax,%rax
    5ffa091: je 5ffa2f0
    5ffa2f8: mov 0x88(%rsp),%rax
    5ffa30a: test %rax,%rax
    5ffa30d: jne 5ffa3b0        (msg1 = the factory's string)

Both arms rejoin the common tail at 0x5ffa0af, which runs manager op 3 on
the record (0x5ffa0d7..0x5ffa0e2) and destroys an object left in the slot
(0x5ffa173..0x5ffa180). The twin 0x5ffb250 does the same (0x5ffb608,
0x5ffb61d, 0x5ffb32d..0x5ffb338, 0x5ffb3ca).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from registry_factory_dispatch_115 import (  # noqa: E402
    K_INVALID_ARGUMENT,
    TYPE_BLOCK_CIPHER,
    TYPE_ENCRYPTION_PROVIDER,
    FactoryEntry,
    FactoryRecord,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    Status,
    dispatch,
)

INVOKER = 0x5FF7120
MANAGER = 0x5FEFAB0


def run(creator, type_name=TYPE_BLOCK_CIPHER, events=None):
    class Record(FactoryRecord):
        def clone(self):
            return Record(self.manager, self.invoker, self.functor)

        def destroy(self):
            if events is not None:
                events.append("record")

    entry = FactoryEntry("X", [], INVOKER, MANAGER)
    entry.record = Record(MANAGER, INVOKER)
    library = ObjectLibrary("test")
    library.entries[type_name] = [entry]
    registry = ObjectRegistry()
    registry.add_library(library)
    slot = SharedSlot()
    status, _ = dispatch(registry, "X", slot, {INVOKER: creator}, type_name)
    return status, slot


class NullFactory(unittest.TestCase):
    def test_factory_message_is_reported(self):
        def creator(record, name, raw_slot, message_slot):
            message_slot[0] = "bad block size"
            return None

        for type_name in (TYPE_BLOCK_CIPHER, TYPE_ENCRYPTION_PROVIDER):
            status, slot = run(creator, type_name)
            self.assertEqual(
                status, Status(K_INVALID_ARGUMENT, "bad block size: X"))
            self.assertIsNone(slot.object)

    def test_empty_message_falls_back(self):
        def creator(record, name, raw_slot, message_slot):
            self.assertEqual(message_slot, [""])
            return None

        for type_name in (TYPE_BLOCK_CIPHER, TYPE_ENCRYPTION_PROVIDER):
            status, _ = run(creator, type_name)
            self.assertEqual(
                status, Status(K_INVALID_ARGUMENT,
                               "Could not load " + type_name + ": X"))

    def test_record_then_leftover_object_are_destroyed(self):
        events = []

        class Leftover:
            def destroy(self):
                events.append("object")

        def creator(record, name, raw_slot, message_slot):
            raw_slot[0] = Leftover()
            return None

        status, slot = run(creator, events=events)
        self.assertEqual(status.code, K_INVALID_ARGUMENT)
        self.assertEqual(events, ["record", "object"])
        self.assertIsNone(slot.object)


if __name__ == "__main__":
    unittest.main()
