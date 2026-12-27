import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json
import catalogue as c
class T(unittest.TestCase):
    def test_non_positive_shard_rows_refused(self):
        for bad in (0, -1):
            with self.assertRaises(ValueError):
                c.published_data_shards([{'id':'a'}], shard_rows=bad)
    def test_positive_shard_rows_publish_every_row(self):
        files=c.published_data_shards([{'id':'a'},{'id':'b'}], shard_rows=1)
        index=json.loads(files[c.DATA_COVERAGE_INDEX])
        self.assertEqual((index['total_windows'], len(index['shards'])), (2, 2))
if __name__=='__main__': unittest.main()
