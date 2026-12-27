import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import rea_mcp_check as m
class T(unittest.TestCase):
    def test_initialize_without_capabilities_or_identity_refused(self):
        with self.assertRaises(RuntimeError):
            m.validate_initialize({'protocolVersion': m.PROTOCOL_VERSION})
    def test_complete_initialize_ok(self):
        result={'protocolVersion':m.PROTOCOL_VERSION,'capabilities':{},
                'serverInfo':{'name':'rea','version':'1'}}
        self.assertEqual(m.validate_initialize(result), m.PROTOCOL_VERSION)
if __name__=='__main__': unittest.main()
