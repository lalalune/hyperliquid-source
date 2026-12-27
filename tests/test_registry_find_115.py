#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec=importlib.util.spec_from_file_location("registry_find_115", os.path.join(ROOT,"tools","registry_find_115.py"))
mod=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class ClearTest(unittest.TestCase):
    def test_clear_destroys_every_node(self):
        m=mod.OptionsMap(); refs=[]
        for k in ("a","b","c"):
            r=m.index(k); r.set(k.upper()); refs.append(r)
        self.assertEqual(sorted(m.items()),[("a","A"),("b","B"),("c","C")])
        m.clear()
        self.assertEqual(m.items(),[]); self.assertEqual(len(m),0)
        self.assertEqual([r.get() for r in refs],[None,None,None])
    def test_map_reusable_after_clear(self):
        m=mod.OptionsMap(); m.index("x").set("1"); m.clear(); m.index("y").set("2")
        self.assertEqual(m.find("y"),"2"); self.assertIsNone(m.find("x"))
if __name__=="__main__": unittest.main()
