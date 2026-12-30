import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import unittest

m = load('census_evidence')
class T(unittest.TestCase):
    def test_non_dict_row_does_not_repeat_owned_window(self):
        self.assertFalse(m.repeats_owned_window({(10, 20): 'a' * 64}, 'not-a-row', 10, 20))
    def test_dict_row_with_matching_digest_still_repeats(self):
        self.assertTrue(m.repeats_owned_window({(10, 20): 'a' * 64}, {'target_body_sha256': 'a' * 64}, 10, 20))
if __name__ == '__main__': unittest.main()
