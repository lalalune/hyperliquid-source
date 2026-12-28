import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import string_dispose_50740_115 as mod
class Run683(unittest.TestCase):
    def test_float_keys_refuse(self):
        fields = {float(o): mod.StringField("p%x" % o, 3, False)
                  for o in mod.FIELD_OFFSETS}
        with self.assertRaises(ValueError):
            mod.Record(fields)
    def test_well_formed_control(self):
        fields = {o: mod.StringField("p%x" % o, 3, False)
                  for o in mod.FIELD_OFFSETS}
        out = mod.dispose_record_strings(mod.Record(fields))
        self.assertEqual(len(out), len(mod.FIELD_OFFSETS))
        self.assertTrue(all(size == 4 for _, size in out))
if __name__ == "__main__":
    unittest.main()
