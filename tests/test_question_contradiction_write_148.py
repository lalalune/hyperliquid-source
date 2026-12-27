import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json, tempfile
import question_registry as q
URL='https://github.com/lalalune/hyperliquid-source/pull/1'
class T(unittest.TestCase):
    def root(self,td):
        root=Path(td); p=root/'research/questions'; p.mkdir(parents=True)
        row={'evidence_review':[{'url':URL,'decision':'ok'}],'contradictions':[]}
        (p/'qcp-x.json').write_text(json.dumps(row))
        return root,p/'qcp-x.json'
    def test_invalid_url_not_persisted(self):
        with tempfile.TemporaryDirectory() as td:
            root,path=self.root(td); before=path.read_bytes()
            with self.assertRaises(ValueError):
                q.record_contradiction(root,'qcp-x',url='https://example.com/1',summary='s',against_review_url=URL)
            self.assertEqual(path.read_bytes(),before)
    def test_load_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            root,path=self.root(td); before=path.read_bytes()
            with self.assertRaises(Exception):
                q.record_contradiction(root,'qcp-x',url=URL,summary='s',against_review_url=URL)
            self.assertEqual(path.read_bytes(),before)
if __name__=='__main__': unittest.main()
