import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import rea_smoke as r
BASE={'version':'7.2.0','targets':{'115':'artifacts/node/115/hl-node'}}
class T(unittest.TestCase):
    def test_default_target_must_name_a_target(self):
        with self.assertRaises(ValueError):
            r.validate_config({**BASE,'default_target':'visor'})
    def test_known_default_target_passes(self):
        self.assertEqual(r.validate_config({**BASE,'default_target':'115'})['default_target'],'115')
if __name__=='__main__': unittest.main()
