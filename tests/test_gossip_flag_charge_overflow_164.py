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

m=load('gossip_response_record')
P={'readCharge':0,'readThreshold':8,'markerFloor':251,'someMarker':1,
   'flagCharge':5,'flagLimitCondition':'jae'}
class T(unittest.TestCase):
    def test_flag_charge_past_u64_is_e2(self):
        out=m.relation(bytes(5),1,m.U64-2,m.U64,P)
        self.assertTrue(out.startswith('e2|'),out)
    def test_ordinary_flag_charge_still_ok(self):
        out=m.relation(bytes(5),1,0,m.U64,P)
        self.assertTrue(out.startswith('ok:0:0:0:0:-|5|5'),out)

if __name__=='__main__': unittest.main()
