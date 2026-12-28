import importlib.util, os, pathlib, unittest
TOOL = "count_range_destroy_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _element():
    return {"trees": {off: None for off in m.TREE_OFFSETS},
            "strings": {off: m.StringField("inline")
                        for off in m.STRING_OFFSETS}}


def _obj(element):
    return {"count": 1, "counted_base_present": True,
            "counted_elements": [element],
            "range_begin_present": False, "range_elements": []}


class T(unittest.TestCase):
    def test_deleted_field_raises_value_error(self):
        element = _element()
        field = m.StringField("heap", 10)
        del field.kind
        element["strings"][0] = field
        with self.assertRaises(ValueError):
            m.destroy_counted_and_range(_obj(element))
        element = _element()
        node = m.Node("n1")
        del node.label
        element["trees"][m.TREE_OFFSETS[0]] = node
        with self.assertRaises(ValueError):
            m.destroy_counted_and_range(_obj(element))

    def test_well_formed_control(self):
        element = _element()
        element["strings"][0] = m.StringField("heap", 10)
        node = m.Node("n1", str_a=m.StringField("heap", 5))
        element["trees"][m.TREE_OFFSETS[0]] = node
        self.assertEqual(
            m.destroy_counted_and_range(_obj(element)),
            [("delete-string-A", "n1", 6),
             ("delete-node", "n1", 0x60),
             ("delete-string", "0x0", 11)])
