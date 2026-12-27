import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import tempfile
from unittest import mock
import rea
class T(unittest.TestCase):
    def test_non_object_package_metadata_is_value_error(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); pkg=root/'node_modules/rea-agents'; pkg.mkdir(parents=True)
            (pkg/'package.json').write_text('[]')
            with mock.patch.object(rea,'ROOT',root), \
                 mock.patch.object(rea,'find_node',lambda: Path('/bin/true')), \
                 mock.patch.object(rea,'environment',lambda node: {}):
                with self.assertRaises(ValueError):
                    rea.main([])
if __name__=='__main__': unittest.main()
