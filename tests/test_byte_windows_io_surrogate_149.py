import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json, tempfile
import byte_windows_io as b
class T(unittest.TestCase):
    def test_unencodable_index_refuses_whole_registry(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'research').mkdir()
            index=root/'research/byte-windows.json'; shard=root/'research/shard.json'
            index.write_text(json.dumps({'schema_version':1,'shards':['research/shard.json'],'windows':[]}))
            shard.write_text(json.dumps({'schema_version':1,'windows':[{'id':'w1','start':1}]}))
            before=(index.read_bytes(), shard.read_bytes())
            with self.assertRaises(UnicodeEncodeError):
                b.replace_windows(root, {'w1':{'id':'w1','start':2}},
                                  evidence_sha256={'research/shard.json':'\ud800'})
            self.assertEqual((index.read_bytes(), shard.read_bytes()), before)
    def test_plain_replacement_still_writes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'research').mkdir()
            (root/'research/byte-windows.json').write_text(json.dumps({'schema_version':1,'shards':['research/shard.json'],'windows':[]}))
            (root/'research/shard.json').write_text(json.dumps({'schema_version':1,'windows':[{'id':'w1','start':1}]}))
            b.replace_windows(root, {'w1':{'id':'w1','start':2}})
            self.assertEqual(json.loads((root/'research/shard.json').read_text())['windows'][0]['start'],2)
if __name__=='__main__': unittest.main()
