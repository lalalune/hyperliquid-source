import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import async_duration_step_2f760_115 as mod
class Run685(unittest.TestCase):
    def test_malformed_callback_store_poisons_tag(self):
        obj = mod.StepObject(3, value_flag=1)
        def cb(event):
            if event[0] == "predicate":
                obj.value_flag = "x"
        with self.assertRaises(ValueError):
            mod.step(obj, False, True, on_call=cb)
        self.assertEqual(obj.tag, 2)
        with self.assertRaises(mod.GuardPanic):
            mod.step(obj, False, True)
    def test_well_formed_control(self):
        obj = mod.StepObject(3, value_flag=1)
        def cb(event):
            if event[0] == "predicate":
                obj.value_flag = 0
        result, effects = mod.step(obj, False, True, on_call=cb)
        self.assertFalse(result)
        self.assertIn(("destroy", mod.DESTRUCTOR_FOR_FLAG_ZERO), effects)
        self.assertEqual(obj.tag, 1)
if __name__ == "__main__":
    unittest.main()
