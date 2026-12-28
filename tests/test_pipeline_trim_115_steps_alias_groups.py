import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "pipeline_trim_115", tools / "pipeline_trim_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StepsAliasesGroupsTest(unittest.TestCase):
    def test_aliased_steps_refused_groups_untouched(self):
        m = _load()
        groups = [(0, 1), (5, 5)]
        with self.assertRaises(m.PipelineTrimError):
            m.pipeline_prologue(2, groups, 0, steps=groups)
        self.assertEqual(groups, [(0, 1), (5, 5)])

    def test_separate_steps_list_still_records(self):
        m = _load()
        groups = [(0, 1), (5, 5)]
        steps = []
        trimmed, seq, final = m.pipeline_prologue(
            2, groups, 0, steps=steps)
        self.assertEqual((trimmed, final), (1, "via-0x5f6d700"))
        self.assertIs(seq, steps)
        self.assertEqual(groups, [(0, 1), (5, 5)])
        self.assertEqual(steps[0], ("0x5f6b660",))


if __name__ == "__main__":
    unittest.main()
