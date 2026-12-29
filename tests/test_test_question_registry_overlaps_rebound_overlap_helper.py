import importlib.util, os, pathlib, unittest
TOOL = "test_question_registry_overlaps"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
def _find(questions):
    seen, out = set(), []
    for i in range(len(questions)):
        for j in range(i + 1, len(questions)):
            for r1 in questions[i]["binary_ranges"]:
                for r2 in questions[j]["binary_ranges"]:
                    s = max(int(r1["start"], 16), int(r2["start"], 16))
                    e = min(int(r1["end"], 16), int(r2["end"], 16))
                    if s < e:
                        key = (questions[i]["question_id"], questions[j]["question_id"], s, e)
                        if key not in seen:
                            seen.add(key)
                            out.append({"overlap_start": hex(s), "overlap_end": hex(e)})
    return out
_sib = types.ModuleType("question_registry")
_sib.find_binary_overlaps = _find
sys.modules["question_registry"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.Overlaps)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_overlap_helper(self):
        orig = _sib.find_binary_overlaps
        _sib.find_binary_overlaps = lambda questions: []
        try:
            self.assertTrue(_suite_ok())
        finally:
            _sib.find_binary_overlaps = orig
    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
