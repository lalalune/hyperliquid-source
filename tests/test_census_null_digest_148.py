import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json, tempfile
import census_evidence as c
DIG='a'*64
class T(unittest.TestCase):
    def test_null_source_digest_falls_back(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); d=root/'research/work-items/x-relocations-wave'; d.mkdir(parents=True)
            (d/'comparison.json').write_text(json.dumps({'records':[
                {'id':'pre-1','start':16,'end':32,'target_body_sha256':DIG,
                 'source_body_sha256':None,'sha256':None}]}))
            reg={'windows':[{'id':'pre-1','start':16,'end':32,'target':'node115','target_body_sha256':DIG}]}
            out=c._own_measurements(root,reg,'pre-')
            self.assertEqual({row[4] for row in out},{DIG})
if __name__=='__main__': unittest.main()
