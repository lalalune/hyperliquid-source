import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('id_configure_helpers_115')
class T(unittest.TestCase):
    def test_early_arms_copy(self):
        for args in [("", "id1","bss",True),("bss","id1","bss",True),("plain","id1","bss",True)]:
            parsed={"k":"v"}
            out,surviving,status=m.resolve_id_name(args[0],args[1],args[2],args[3],parsed)
            self.assertEqual(surviving,{"k":"v"}); surviving["k"]="changed"
            self.assertEqual(parsed,{"k":"v"})

if __name__=='__main__': unittest.main()
