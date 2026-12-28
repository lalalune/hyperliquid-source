import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
for _name, _attr in (("elf_index", "sections"),
                     ("fde_extents", "eh_frame_records")):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        setattr(_mod, _attr, lambda *a, **k: None)
        sys.modules[_name] = _mod

import file_checksum_get_factory115 as m


class _B(bytes):
    pass


class ExactStateOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in ("yes", 1, 0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.fresh_state(threaded=value)
        for value in (bytearray(b"ab"), memoryview(b"ab"), _B(b"ab"),
                      "ab", 5, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.authenticate(value)
        for value in ("yes", 1, 0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.fresh_state(threaded=value)
        for value in (True, "1", 1.5, None, -1):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.initialised_state(live=value)
        for field, value in (("guard", False), ("use_count", True),
                             ("live_copies", 1.0),
                             ("threaded", "yes")):
            state = m.initialised_state(live=1)
            state[field] = value
            with self.assertRaises(ValueError, msg=field):
                m.call_getter_model(state)
        with self.assertRaises(ValueError):
            m.run_sequence_model(m.fresh_state(), "GX")
        with self.assertRaises(ValueError):
            m.run_sequence_model(m.fresh_state(), ["G"])

    def test_well_formed_preserved(self):
        self.assertEqual(m.call_getter_model(m.fresh_state()),
                         ("A", "B", 2, True, "lock"))
        self.assertEqual(
            m.call_getter_model(m.fresh_state(threaded=True))[4], "plain")
        self.assertEqual(m.release_copy_model(
            m.initialised_state(live=1)), 1)
        five = m.run_sequence_model(m.fresh_state(), "GGGGG")
        self.assertEqual((five["final_use"], five["init_runs"]), (6, 1))
        self.assertEqual(
            m.run_sequence_reference(m.fresh_state(), "GR")["final_use"], 1)


if __name__ == "__main__":
    unittest.main()
