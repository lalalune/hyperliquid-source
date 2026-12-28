import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "drain_append_527a0_115", tools / "drain_append_527a0_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GrowthOverwritesChunkTest(unittest.TestCase):
    def _deque(self, m, occupied):
        c0 = [0] * 64
        c1 = [7] * 64 if occupied else None
        return m.Deque([c0, c1, None], (0, 0), (0, 63)), c1

    def test_occupied_growth_slot_refuses(self):
        m = _load()
        dq, c1 = self._deque(m, True)
        with self.assertRaises(ValueError):
            m.drain(0x1234, dq, m.Source([1] + [0] * 7, [], 1))
        self.assertIs(dq.slots[1], c1)

    def test_free_growth_slot_control(self):
        m = _load()
        dq, _ = self._deque(m, False)
        m.drain(0x1234, dq, m.Source([1] + [0] * 7, [], 1))
        self.assertEqual(dq.finish, (1, 0))
        self.assertEqual(dq.slots[0][63], 1)


if __name__ == "__main__":
    unittest.main()
