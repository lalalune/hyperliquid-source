import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "filter_policy_dispatch_115", tools / "filter_policy_dispatch_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


import signal


class ParentCycleTest(unittest.TestCase):
    def test_cyclic_parent_refuses(self):
        m = _load()
        reg = m.ObjectRegistry()
        reg.parent = reg

        def _timeout(signum, frame):
            raise TimeoutError("lookup did not terminate")

        old = signal.signal(signal.SIGALRM, _timeout)
        signal.setitimer(signal.ITIMER_REAL, 5)
        try:
            with self.assertRaises(ValueError):
                m.lookup(reg, "NoSuchPolicy")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)

    def test_acyclic_parent_control(self):
        m = _load()
        parent = m.ObjectRegistry()
        parent.add_library(m.policy_library())
        child = m.ObjectRegistry(parent=parent)
        self.assertIsNotNone(m.lookup(child, "FilterPolicy"))
        self.assertIsNone(m.lookup(child, "NoSuchPolicy"))


if __name__ == "__main__":
    unittest.main()
