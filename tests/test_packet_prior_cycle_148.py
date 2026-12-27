import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import packet_files as pf
class T(unittest.TestCase):
    def test_cycle_refused_not_loop(self):
        a={'id':'w','evidence':'research/work-items/other/x'}
        b={'id':'w','evidence':'research/work-items/other/y'}
        a['prior_candidate']=b; b['prior_candidate']=a
        orig=pf.previous
        pf.previous=lambda row,live=None: row['prior_candidate']
        try:
            with self.assertRaises(ValueError):
                pf.packet_row(a,'mine')
            self.assertFalse(pf.kept(a,{'id':'z','evidence':'e'}))
        finally:
            pf.previous=orig
if __name__=='__main__': unittest.main()
