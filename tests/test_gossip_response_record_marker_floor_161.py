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

m=load('gossip_response_record')
def params(floor):
    return {'readCharge':1,'readThreshold':8,'markerFloor':floor,'someMarker':1,'flagCharge':1,'flagLimitCondition':'jae'}
class T(unittest.TestCase):
    def test_floor_past_width_markers_is_refused(self):
        with self.assertRaises(ValueError):
            m.relation(bytes([251,0x34,0x12,2,3,4,0]),0,0,0,params(252))
    def test_ordinary_record_still_reads(self):
        self.assertEqual(m.relation(bytes([1,2,3,4,0]),0,0,0,params(251)),'ok:1:2:3:4:-|5|0')
if __name__=='__main__': unittest.main()
