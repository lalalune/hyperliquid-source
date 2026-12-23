import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import destructor_5d55110_115 as m
def _obj(teardown=None, inline=None, strings=None):
    if strings is None:
        strings = {off: m.StringField("inline") for off in m.STRING_OFFSETS}
    return {"teardown_list": teardown, "inline_list": inline,
            "strings": strings}
class AliasedString(unittest.TestCase):
    def test_aliased_heap_field_refuses(self):
        shared = m.StringField("heap", 3)
        strings = {off: m.StringField("inline") for off in m.STRING_OFFSETS}
        strings[0x290] = shared; strings[0x270] = shared
        with self.assertRaises(ValueError): m.destroy_object(_obj(strings=strings))
        node = m.Node("N", str_a=shared, str_b=shared)
        with self.assertRaises(ValueError): m.destroy_object(_obj(inline=node))
        strings = {off: m.StringField("inline") for off in m.STRING_OFFSETS}
        strings[0x00] = shared
        node = m.Node("N", str_a=shared)
        with self.assertRaises(ValueError):
            m.destroy_object(_obj(inline=node, strings=strings))
    def test_distinct_and_inline_preserved(self):
        strings = {off: m.StringField("inline") for off in m.STRING_OFFSETS}
        strings[0x290] = m.StringField("heap", 5)
        strings[0x270] = m.StringField("heap", 5)
        out = m.destroy_object(_obj(strings=strings))
        self.assertEqual(out, [("delete-string", "0x290", 6),
                               ("delete-string", "0x270", 6)])
        inline = m.StringField("inline")
        strings = {off: inline for off in m.STRING_OFFSETS}
        self.assertEqual(m.destroy_object(_obj(strings=strings)), [])
if __name__ == "__main__": unittest.main()
