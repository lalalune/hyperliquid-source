import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m = load('element_reset_115')
class T(unittest.TestCase):
    def _obj(self, node2, node1):
        empty = {'elements': [], 'live': 0}
        return {
            'dword_0x00': 1, 'buf_0x08': bytearray(b'x'), 'qword_0x10': 1,
            'field_0x20': 7, 'buf_0x28': bytearray(b'x'), 'qword_0x30': 1,
            'block_0x48': bytearray(0x38),
            'array_0x80': dict(empty),
            'list_0xa8': {'head': node1, 'field_0xb0': 0, 'field_0xb8': 0, 'field_0xc0': 9},
            'array_0xc8': dict(empty), 'array_0xe0': dict(empty),
            'field_0xf8': 3, 'field_0x100': 0, 'field_0x110': 4, 'field_0x118': 0,
            'field_0x128': 1, 'field_0x130': 1, 'field_0x134': 1, 'field_0x140': 1,
            'buf_0x138': bytearray(b'x'),
            'field_0x158': 1, 'field_0x15c': 1, 'field_0x168': 1,
            'buf_0x160': bytearray(b'x'),
        }
    def test_bad(self):
        node2 = {'id': 'n2', 'next': None, 'callee_arg': 2}
        node1 = {'id': 'n1', 'next': node2, 'callee_arg': 1}
        def callback(arg):
            if arg == 1:
                node1['next'] = None
        result = m.element_reset(self._obj(node2, node1), callback)
        self.assertEqual(result['node_calls'], [1, 2])
        self.assertEqual(result['deletes'], [('n1', 0x30), ('n2', 0x30)])
    def test_ok(self):
        node2 = {'id': 'n2', 'next': None, 'callee_arg': 2}
        node1 = {'id': 'n1', 'next': node2, 'callee_arg': 1}
        result = m.element_reset(self._obj(node2, node1), lambda arg: None)
        self.assertEqual(result['node_calls'], [1, 2])
        self.assertEqual(result['deletes'], [('n1', 0x30), ('n2', 0x30)])
