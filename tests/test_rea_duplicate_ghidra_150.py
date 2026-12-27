import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import rea_mcp_check as m
def state(cands):
    return {'result':{'open':False,'server_identity':{'package':{'version':'1'},'catalog':{}},
      'analysis_provider_candidates':cands}}
def cand(status): return {'provider':{'id':'ghidra'},'availability':{'status':status}}
class T(unittest.TestCase):
    def test_duplicate_ghidra_candidates_refused(self):
        with self.assertRaises(RuntimeError):
            m.validate_binary_session(state([cand('unavailable'),cand('available')]), '1')
    def test_single_ghidra_candidate_ok(self):
        _, g = m.validate_binary_session(state([cand('available')]), '1')
        self.assertEqual(g['availability']['status'], 'available')
if __name__=='__main__': unittest.main()
