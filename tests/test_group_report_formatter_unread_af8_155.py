import importlib, importlib.util, os, sys, unittest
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

m = load('group_report_formatter_115')
OBJ = {"flag_a90": 1, "count": 0, "max_score": 1.5,
       "bd0": 0, "bc8": 0, "b38": 0}
class T(unittest.TestCase):
    def test_af8_unread_when_flag_skips_special_branch(self):
        out = m.format_group_report(dict(OBJ), [])
        self.assertTrue(out.endswith("] max score 1.50"), out)
    def test_special_branch_still_reads_af8(self):
        obj = dict(OBJ, flag_a90=0, count=2, af8=2.0, af0=0,
                   arr18=[64])
        out = m.format_group_report(obj, [(0, 8), (0, 16)])
        self.assertTrue(out.startswith(
            "base level 0 level multiplier 2.00 "
            "max bytes base 64 "), out)
if __name__ == '__main__': unittest.main()
