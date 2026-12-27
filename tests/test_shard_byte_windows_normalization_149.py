import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json, tempfile
import shard_byte_windows as s
class T(unittest.TestCase):
    def test_normalization_spellings_plan_one_shard(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'research').mkdir()
            index=root/'research/byte-windows.json'
            index.write_text(json.dumps({'schema_version':1,'windows':[
                {'id':'a','component':'caf\u00e9'},
                {'id':'b','component':'cafe\u0301'}]}, ensure_ascii=False), encoding='utf-8')
            before=index.read_bytes()
            with self.assertRaises(ValueError):
                s.shard_registry(root)
            self.assertEqual(index.read_bytes(), before)
            self.assertFalse((root/'research/byte-windows').exists())
if __name__=='__main__': unittest.main()
